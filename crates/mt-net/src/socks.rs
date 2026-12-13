//! SOCKS5 client handshake (RFC 1928, username/password RFC 1929), sans-IO.

use std::net::SocketAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocksError {
    /// Not a SOCKS5 server, or a malformed answer.
    Protocol,
    /// The server wants authentication we don't have, or rejected our credentials.
    Auth,
    /// The server refused to connect (REP code).
    Refused(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Method,
    Auth,
    Reply,
}

pub(crate) struct Socks5 {
    target: SocketAddr,
    auth: Option<(Vec<u8>, Vec<u8>)>,
    step: Step,
    buf: Vec<u8>,
}

impl Socks5 {
    /// Start: the greeting goes into `out`.
    pub fn start(target: SocketAddr, auth: Option<(&str, &str)>, out: &mut Vec<u8>) -> Socks5 {
        let auth = auth.map(|(u, p)| {
            let cut = |s: &str| s.as_bytes()[..s.len().min(255)].to_vec();
            (cut(u), cut(p))
        });
        if auth.is_some() {
            out.extend_from_slice(&[5, 2, 0, 2]);
        } else {
            out.extend_from_slice(&[5, 1, 0]);
        }
        Socks5 { target, auth, step: Step::Method, buf: Vec::with_capacity(32) }
    }

    /// Feed received bytes; what to send next goes into `out`. Returns how many bytes of
    /// `data` were used once the tunnel is open.
    pub fn on_data(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<Option<usize>, SocksError> {
        let mut used = 0;
        while used < data.len() {
            let need = self.need();
            let take = (need - self.buf.len()).min(data.len() - used);
            self.buf.extend_from_slice(&data[used..used + take]);
            used += take;
            if self.buf.len() < need {
                break;
            }
            // The reply's length depends on its address type.
            if self.step == Step::Reply && self.need() > need {
                continue;
            }
            let b = std::mem::take(&mut self.buf);
            match self.step {
                Step::Method => {
                    if b[0] != 5 {
                        return Err(SocksError::Protocol);
                    }
                    match (b[1], &self.auth) {
                        (0, _) => self.connect(out),
                        (2, Some((u, p))) => {
                            out.push(1);
                            out.push(u.len() as u8);
                            out.extend_from_slice(u);
                            out.push(p.len() as u8);
                            out.extend_from_slice(p);
                            self.step = Step::Auth;
                        }
                        _ => return Err(SocksError::Auth),
                    }
                }
                Step::Auth => {
                    if b[1] != 0 {
                        return Err(SocksError::Auth);
                    }
                    self.connect(out);
                }
                Step::Reply => {
                    if b[0] != 5 {
                        return Err(SocksError::Protocol);
                    }
                    if b[1] != 0 {
                        return Err(SocksError::Refused(b[1]));
                    }
                    return Ok(Some(used));
                }
            }
        }
        Ok(None)
    }

    fn connect(&mut self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[5, 1, 0]);
        match self.target {
            SocketAddr::V4(a) => {
                out.push(1);
                out.extend_from_slice(&a.ip().octets());
            }
            SocketAddr::V6(a) => {
                out.push(4);
                out.extend_from_slice(&a.ip().octets());
            }
        }
        out.extend_from_slice(&self.target.port().to_be_bytes());
        self.step = Step::Reply;
    }

    /// Bytes needed to finish the current answer.
    fn need(&self) -> usize {
        match self.step {
            Step::Method | Step::Auth => 2,
            Step::Reply => match self.buf.get(3) {
                None => 4,
                Some(1) => 4 + 4 + 2,
                Some(4) => 4 + 16 + 2,
                Some(3) => match self.buf.get(4) {
                    None => 5,
                    Some(&n) => 5 + n as usize + 2,
                },
                Some(_) => 4 + 4 + 2,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_auth_ipv4() {
        let mut out = Vec::new();
        let mut s = Socks5::start("149.154.167.40:443".parse().unwrap(), None, &mut out);
        assert_eq!(out, [5, 1, 0]);
        out.clear();
        assert_eq!(s.on_data(&[5, 0], &mut out), Ok(None));
        assert_eq!(out, [5, 1, 0, 1, 149, 154, 167, 40, 1, 187]);
        out.clear();
        // reply with a domain-name bound address, byte by byte, plus one stream byte
        let reply = [5, 0, 0, 3, 3, b'a', b'b', b'c', 0, 80, 0xaa];
        let mut done = None;
        for (i, b) in reply.iter().enumerate() {
            if let Some(n) = s.on_data(std::slice::from_ref(b), &mut out).unwrap() {
                done = Some(i + n);
                break;
            }
        }
        assert_eq!(done, Some(10));
        assert!(out.is_empty());
    }

    #[test]
    fn password_and_refusal() {
        let mut out = Vec::new();
        let mut s = Socks5::start("[2001:b28:f23d:f001::a]:443".parse().unwrap(), Some(("u", "pw")), &mut out);
        assert_eq!(out, [5, 2, 0, 2]);
        out.clear();
        s.on_data(&[5, 2], &mut out).unwrap();
        assert_eq!(out, [1, 1, b'u', 2, b'p', b'w']);
        out.clear();
        s.on_data(&[1, 0], &mut out).unwrap();
        assert_eq!(out[..4], [5, 1, 0, 4]);
        assert_eq!(out.len(), 4 + 16 + 2);
        let mut r = vec![5, 5, 0, 1];
        r.extend_from_slice(&[0; 6]);
        assert_eq!(s.on_data(&r, &mut Vec::new()), Err(SocksError::Refused(5)));

        let mut s = Socks5::start("1.2.3.4:5".parse().unwrap(), None, &mut Vec::new());
        assert_eq!(s.on_data(&[5, 0xff], &mut Vec::new()), Err(SocksError::Auth));
        let mut s = Socks5::start("1.2.3.4:5".parse().unwrap(), None, &mut Vec::new());
        assert_eq!(s.on_data(b"HTTP", &mut Vec::new()), Err(SocksError::Protocol));
    }
}
