//! `cargo run -p tl-gen --bin tl-corpus -- <schema.tl> <out.bin> [rounds] [seed]`
//!
//! Writes random valid encodings of every definition: per entry a u32 kind
//! (0 = constructor, 1 = function), a u32 length and the boxed bytes.
use tl_gen::corpus::{Corpus, Rng};
use tl_parser::Category;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    assert!(a.len() >= 3, "usage: tl-corpus <schema.tl> <out.bin> [rounds] [seed]");
    let rounds: usize = a.get(3).map_or(8, |v| v.parse().unwrap());
    let seed: u64 = a.get(4).map_or(1, |v| v.parse().unwrap());
    let src = std::fs::read_to_string(&a[1]).expect("schema");
    let defs = tl_parser::parse_schema(&src, Default::default()).expect("parse schema");
    let corpus = Corpus::new(&defs);
    let mut rng = Rng::new(seed);
    let (mut out, mut buf, mut n) = (Vec::new(), Vec::new(), 0);
    for _ in 0..rounds {
        for d in &defs {
            buf.clear();
            corpus.encode(d, &mut rng, &mut buf);
            out.extend_from_slice(&u32::from(d.category == Category::Function).to_le_bytes());
            out.extend_from_slice(&(buf.len() as u32).to_le_bytes());
            out.extend_from_slice(&buf);
            n += 1;
        }
    }
    std::fs::write(&a[2], &out).expect("write");
    eprintln!("{n} entries, {} bytes", out.len());
}
