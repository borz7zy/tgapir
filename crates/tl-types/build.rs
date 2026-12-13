use std::path::PathBuf;

fn generate(schema: &str, root: &str, prefix: Option<&str>, out: &str) {
    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../schema");
    let path = dir.join(schema);
    println!("cargo:rerun-if-changed={}", path.display());
    let src = std::fs::read_to_string(&path).expect("schema");
    let defs = tl_parser::parse_schema(&src, Default::default()).expect("parse schema");
    let cfg = tl_gen::Config { root, feature_prefix: prefix, debug: std::env::var_os("CARGO_FEATURE_DEBUG").is_some() };
    let code = tl_gen::generate(&defs, &cfg);
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    std::fs::write(out_dir.join(out), code).unwrap();
}

fn main() {
    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../schema");
    let layer = std::fs::read_to_string(dir.join("LAYER")).unwrap();
    println!("cargo:rerun-if-changed={}", dir.join("LAYER").display());
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    std::fs::write(out_dir.join("layer.rs"), format!("pub const LAYER: i32 = {};\n", layer.trim())).unwrap();
    generate("telegram_api.tl", "crate::api", Some("ns-"), "api.rs");
    generate("mtproto_api.tl", "crate::mtproto", None, "mtproto.rs");
}
