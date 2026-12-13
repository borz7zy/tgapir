//! `rpc_error` helpers: classify the error text the server sends.

/// An `rpc_error` with its text split into name and numeric argument
/// (`FLOOD_WAIT_7` -> name `FLOOD_WAIT`, value 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    pub code: i32,
    pub name: String,
    pub value: Option<u32>,
}

impl RpcError {
    pub fn new(code: i32, message: &[u8]) -> Self {
        let text = String::from_utf8_lossy(message);
        // The number is the last `_`-separated part that parses (`FLOOD_WAIT_7`,
        // `PHONE_MIGRATE_2`, `FLOOD_PREMIUM_WAIT_30`).
        match text.rsplit_once('_') {
            Some((head, tail)) if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) => {
                RpcError { code, name: head.to_string(), value: tail.parse().ok() }
            }
            _ => RpcError { code, name: text.into_owned(), value: None },
        }
    }

    /// Seconds to wait for `FLOOD_WAIT_X` / `FLOOD_PREMIUM_WAIT_X` / `SLOWMODE_WAIT_X`.
    pub fn wait_seconds(&self) -> Option<u32> {
        if self.name.ends_with("_WAIT") { self.value } else { None }
    }

    /// Target datacenter of `PHONE_MIGRATE_X`, `USER_MIGRATE_X`, `NETWORK_MIGRATE_X`,
    /// `FILE_MIGRATE_X`, `STATS_MIGRATE_X`.
    pub fn migrate_dc(&self) -> Option<i32> {
        if self.code == 303 || self.name.ends_with("_MIGRATE") { self.value.map(|v| v as i32) } else { None }
    }

    pub fn is(&self, name: &str) -> bool {
        self.name == name
    }
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.value {
            Some(v) => write!(f, "rpc error {}: {}_{}", self.code, self.name, v),
            None => write!(f, "rpc error {}: {}", self.code, self.name),
        }
    }
}

impl std::error::Error for RpcError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse() {
        let e = RpcError::new(420, b"FLOOD_WAIT_31");
        assert_eq!(e.wait_seconds(), Some(31));
        let e = RpcError::new(303, b"PHONE_MIGRATE_4");
        assert_eq!(e.migrate_dc(), Some(4));
        let e = RpcError::new(400, b"PHONE_CODE_INVALID");
        assert!(e.is("PHONE_CODE_INVALID"));
        assert_eq!(e.value, None);
    }
}
