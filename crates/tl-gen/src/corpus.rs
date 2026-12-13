//! Random, valid TL encodings built straight from the schema, independent of the code
//! generators: an oracle for checking generated readers and writers in any language.

use std::collections::HashMap;

use tl_parser::{Category, Definition, ParamType, Type};

/// xorshift64*: deterministic, no dependencies.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.max(1))
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545f4914f6cdd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

pub struct Corpus<'a> {
    by_type: HashMap<String, Vec<&'a Definition>>,
    simple_fn: Option<&'a Definition>,
}

const MAX_DEPTH: u32 = 4;

impl<'a> Corpus<'a> {
    pub fn new(defs: &'a [Definition]) -> Self {
        let mut by_type: HashMap<String, Vec<&Definition>> = HashMap::new();
        for d in defs.iter().filter(|d| d.category == Category::Type) {
            by_type.entry(d.ty.full_name()).or_default().push(d);
        }
        let simple_fn = defs.iter().find(|d| d.category == Category::Function && d.params.is_empty());
        Corpus { by_type, simple_fn }
    }

    /// Boxed encoding of `d` (constructor id, then fields).
    pub fn encode(&self, d: &Definition, rng: &mut Rng, out: &mut Vec<u8>) {
        self.encode_def(d, rng, out, 0);
    }

    fn encode_def(&self, d: &Definition, rng: &mut Rng, out: &mut Vec<u8>, depth: u32) {
        out.extend_from_slice(&d.id.to_le_bytes());
        // Presence is chosen per flag bit: fields sharing a bit appear together.
        let mut flags: HashMap<&str, u32> = HashMap::new();
        for p in &d.params {
            if matches!(p.ty, ParamType::Flags) {
                let mut used = 0u32;
                for q in &d.params {
                    if let ParamType::Normal { flag: Some(f), .. } = &q.ty
                        && f.name == p.name
                    {
                        used |= 1 << f.index;
                    }
                }
                let v = if depth >= MAX_DEPTH { 0 } else { rng.next_u64() as u32 & used };
                flags.insert(&p.name, v);
            }
        }
        for p in &d.params {
            match &p.ty {
                ParamType::Flags => out.extend_from_slice(&flags[p.name.as_str()].to_le_bytes()),
                ParamType::Normal { ty, flag } => {
                    if let Some(f) = flag
                        && flags.get(f.name.as_str()).copied().unwrap_or(0) & (1 << f.index) == 0
                    {
                        continue;
                    }
                    self.value(ty, rng, out, depth + 1);
                }
            }
        }
    }

    fn value(&self, t: &Type, rng: &mut Rng, out: &mut Vec<u8>, depth: u32) {
        if t.generic_ref {
            let f = self.simple_fn.expect("a function without parameters");
            out.extend_from_slice(&f.id.to_le_bytes());
            return;
        }
        if let Some(inner) = &t.generic_arg {
            if t.name == "Vector" {
                out.extend_from_slice(&0x1cb5c415u32.to_le_bytes());
            }
            let n = if depth >= MAX_DEPTH { 0 } else { rng.below(3) } as u32;
            out.extend_from_slice(&n.to_le_bytes());
            for _ in 0..n {
                self.value(inner, rng, out, depth + 1);
            }
            return;
        }
        if t.namespace.is_empty() {
            match t.name.as_str() {
                "int" => return out.extend_from_slice(&(rng.next_u64() as u32).to_le_bytes()),
                "long" => return out.extend_from_slice(&rng.next_u64().to_le_bytes()),
                "double" => return out.extend_from_slice(&((rng.next_u64() % 2_000_001) as f64 / 7.0).to_le_bytes()),
                "Bool" => {
                    let id: u32 = if rng.next_u64() & 1 == 1 { 0x997275b5 } else { 0xbc799737 };
                    return out.extend_from_slice(&id.to_le_bytes());
                }
                "true" => return,
                "int128" => return (0..16).for_each(|_| out.push(rng.next_u64() as u8)),
                "int256" => return (0..32).for_each(|_| out.push(rng.next_u64() as u8)),
                "bytes" => {
                    let len = if rng.below(8) == 0 { 254 + rng.below(300) } else { rng.below(20) };
                    let v: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
                    return tl_bytes(&v, out);
                }
                "string" => {
                    const PIECES: &[&str] = &["a", "Z", "0", " ", "é", "ж", "€", "日本", "😀", "\u{7f}", "\u{0}"];
                    let n = if rng.below(8) == 0 { 100 + rng.below(100) } else { rng.below(8) };
                    let mut s = String::new();
                    for _ in 0..n {
                        s.push_str(PIECES[rng.below(PIECES.len())]);
                    }
                    return tl_bytes(s.as_bytes(), out);
                }
                _ => {}
            }
        }
        let ctors = self.by_type.get(&t.full_name()).unwrap_or_else(|| panic!("no constructors for {t}"));
        let d = if depth >= MAX_DEPTH {
            // the constructor with the fewest required fields ends the recursion
            ctors.iter().min_by_key(|d| d.params.iter().filter(|p| required_object(p)).count()).unwrap()
        } else {
            ctors[rng.below(ctors.len())]
        };
        self.encode_def(d, rng, out, depth);
    }
}

fn required_object(p: &tl_parser::Parameter) -> bool {
    match &p.ty {
        ParamType::Normal { ty, flag: None } => {
            ty.generic_arg.is_none() && !ty.bare && !(ty.namespace.is_empty() && ty.name == "Bool")
        }
        _ => false,
    }
}

fn tl_bytes(v: &[u8], out: &mut Vec<u8>) {
    let head = if v.len() < 254 {
        out.push(v.len() as u8);
        1
    } else {
        out.push(254);
        out.extend_from_slice(&(v.len() as u32).to_le_bytes()[..3]);
        4
    };
    out.extend_from_slice(v);
    out.resize(out.len() + ((4 - (head + v.len()) % 4) % 4), 0);
}
