//! `cargo run -p tl-gen --bin tl-gen-java -- <schema.tl> <LAYER file> <out/Api.java>`
fn main() {
    let a: Vec<String> = std::env::args().collect();
    assert_eq!(a.len(), 4, "usage: tl-gen-java <schema.tl> <LAYER> <out.java>");
    let src = std::fs::read_to_string(&a[1]).expect("schema");
    let layer: i32 = std::fs::read_to_string(&a[2]).expect("LAYER").trim().parse().expect("layer");
    let defs = tl_parser::parse_schema(&src, Default::default()).expect("parse schema");
    let cfg = tl_gen::java::JavaConfig { package: "org.tgapir.tl", class: "Api", layer };
    std::fs::write(&a[3], tl_gen::java::generate_java(&defs, &cfg)).expect("write");
}
