//! Rust code generator for TL schemas parsed by `tl-parser`.
//!
//! For a schema it emits three module trees under a root module:
//! - `types`: one `Copy` struct per constructor (bare encoding);
//! - `enums`: one enum per boxed type, dispatching on the constructor id;
//! - `functions`: one struct per function, implementing `RemoteCall`.
//!
//! Strings are `Bytes<'a>`, vectors `Vector<'a, T>` and object fields `Obj<'a, T>`, all
//! borrowed from the input buffer, so decoding never allocates.

pub mod corpus;
pub mod java;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

use tl_parser::{Category, Definition, ParamType, Type};

pub struct Config<'a> {
    /// Path of the module the output is included into, e.g. `crate::api`.
    pub root: &'a str,
    /// Gate `functions::<namespace>` behind `feature = "<prefix><namespace>"`.
    pub feature_prefix: Option<&'a str>,
    /// Emit `Debug` derives.
    pub debug: bool,
}

const KEYWORDS: &[&str] = &[
    "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in",
    "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "static", "struct", "super", "trait", "true",
    "type", "unsafe", "use", "where", "while", "async", "await", "dyn", "abstract", "become", "box", "do", "final",
    "macro", "override", "priv", "typeof", "unsized", "virtual", "yield", "try", "gen",
];

pub fn field_ident(name: &str) -> String {
    match name {
        "self" | "Self" | "super" | "crate" => format!("is_{name}"),
        n if KEYWORDS.contains(&n) => format!("r#{n}"),
        n => n.to_string(),
    }
}

pub fn pascal(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for part in name.split('_').filter(|p| !p.is_empty()) {
        let mut c = part.chars();
        if let Some(f) = c.next() {
            out.extend(f.to_uppercase());
            out.push_str(c.as_str());
        }
    }
    out
}

fn mod_path(ns: &[String]) -> String {
    let mut s = String::new();
    for n in ns {
        s.push_str(n);
        s.push_str("::");
    }
    s
}

/// Key of a boxed type: `namespace.Name`.
fn type_key(t: &Type) -> String {
    t.full_name()
}

struct Ctx<'a> {
    cfg: &'a Config<'a>,
    /// boxed type key -> constructors
    types: BTreeMap<String, Vec<&'a Definition>>,
    /// bare constructor name (`ns.name`) -> definition
    ctors: HashMap<String, &'a Definition>,
    /// keys (`T:ns.Name` for enums, `C:ns.name` for structs) that need the `'a` lifetime
    lt: HashSet<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Pos {
    /// a struct field: boxed objects are lazy (`Obj`)
    Field,
    /// a vector element or function result: decoded directly
    Direct,
}

impl<'a> Ctx<'a> {
    fn new(cfg: &'a Config<'a>, defs: &'a [Definition]) -> Self {
        let mut types: BTreeMap<String, Vec<&Definition>> = BTreeMap::new();
        let mut ctors = HashMap::new();
        for d in defs.iter().filter(|d| d.category == Category::Type) {
            if d.ty.name == "Bool" || d.ty.name == "True" {
                continue;
            }
            types.entry(type_key(&d.ty)).or_default().push(d);
            ctors.insert(d.full_name(), d);
        }
        let mut cx = Ctx { cfg, types, ctors, lt: HashSet::new() };
        // Fixed point: a lifetime is needed when any field holds borrowed data.
        loop {
            let mut changed = false;
            for d in cx.ctors.values() {
                let key = format!("C:{}", d.full_name());
                if !cx.lt.contains(&key) && d.params.iter().any(|p| cx.param_needs_lt(&p.ty)) {
                    cx.lt.insert(key);
                    changed = true;
                }
            }
            for (k, cs) in &cx.types {
                let key = format!("T:{k}");
                if !cx.lt.contains(&key) && cs.iter().any(|c| cx.lt.contains(&format!("C:{}", c.full_name()))) {
                    cx.lt.insert(key);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        cx
    }

    fn param_needs_lt(&self, p: &ParamType) -> bool {
        match p {
            ParamType::Flags => false,
            ParamType::Normal { ty, .. } => self.type_needs_lt(ty, Pos::Field),
        }
    }

    fn type_needs_lt(&self, t: &Type, pos: Pos) -> bool {
        if t.generic_ref {
            return true;
        }
        if t.namespace.is_empty() {
            match t.name.as_str() {
                "int" | "long" | "double" | "int128" | "int256" | "Bool" | "true" | "True" => return false,
                "string" | "bytes" | "Vector" | "vector" => return true,
                _ => {}
            }
        }
        if t.bare {
            if let Some(c) = self.ctors.get(&t.full_name()) {
                return self.lt.contains(&format!("C:{}", c.full_name()));
            }
            // `%Type` written for a boxed type name
            return self.lt.contains(&format!("T:{}", t.full_name()));
        }
        match pos {
            Pos::Field => true, // Obj<'a, _>
            Pos::Direct => self.lt.contains(&format!("T:{}", type_key(t))),
        }
    }

    fn enum_name(&self, key: &str) -> String {
        let mut parts: Vec<&str> = key.split('.').collect();
        let name = parts.pop().unwrap();
        let ns: Vec<String> = parts.iter().map(|s| s.to_string()).collect();
        let lt = if self.lt.contains(&format!("T:{key}")) { "<'a>" } else { "" };
        format!("{}::enums::{}{}{}", self.cfg.root, mod_path(&ns), pascal(name), lt)
    }

    fn struct_name(&self, d: &Definition) -> String {
        let lt = if self.lt.contains(&format!("C:{}", d.full_name())) { "<'a>" } else { "" };
        format!("{}::types::{}{}{}", self.cfg.root, mod_path(&d.namespace), pascal(&d.name), lt)
    }

    /// Rust type for a TL type at a position.
    fn rust_type(&self, t: &Type, pos: Pos) -> String {
        if t.generic_ref {
            return "crate::rt::Query<'a>".into();
        }
        if t.namespace.is_empty() {
            match t.name.as_str() {
                "int" => return "i32".into(),
                "long" => return "i64".into(),
                "double" => return "f64".into(),
                "int128" => return "[u8; 16]".into(),
                "int256" => return "[u8; 32]".into(),
                "string" | "bytes" => return "crate::rt::Bytes<'a>".into(),
                "Bool" | "true" | "True" => return "bool".into(),
                "Vector" | "vector" => {
                    let arg = t.generic_arg.as_ref().expect("vector without argument");
                    let inner = self.rust_type(arg, Pos::Direct);
                    let v = if t.name == "Vector" { "Vector" } else { "BareVector" };
                    return format!("crate::rt::{v}<'a, {inner}>");
                }
                "X" | "Object" => return "crate::rt::RawObject<'a>".into(),
                _ => {}
            }
        }
        if t.bare
            && let Some(c) = self.ctors.get(&t.full_name())
        {
            return self.struct_name(c);
        }
        let key = type_key(t);
        if !self.types.contains_key(&key) {
            // A result type without constructors (e.g. `HttpWait`): keep the bytes.
            assert!(pos == Pos::Direct, "unknown TL type `{t}`");
            return "crate::rt::RawObject<'a>".into();
        }
        let e = self.enum_name(&key);
        match pos {
            Pos::Field => format!("crate::rt::Obj<'a, {e}>"),
            Pos::Direct => e,
        }
    }
}

fn variant_names(type_name: &str, ctors: &[&Definition]) -> Vec<String> {
    let tp = pascal(type_name);
    let mut names: Vec<String> = ctors
        .iter()
        .map(|c| {
            let cp = pascal(&c.name);
            match cp.strip_prefix(&tp) {
                Some(rest) if rest != "Self" && rest.chars().next().is_some_and(|c| c.is_ascii_uppercase()) => {
                    rest.to_string()
                }
                _ => cp,
            }
        })
        .collect();
    let mut seen = HashSet::new();
    let dup: HashSet<String> = names.iter().filter(|n| !seen.insert((*n).clone())).cloned().collect();
    if !dup.is_empty() {
        for (n, c) in names.iter_mut().zip(ctors) {
            if dup.contains(n) {
                *n = pascal(&c.name);
            }
        }
    }
    names
}

/// Group items by namespace path.
fn by_ns<T>(items: impl Iterator<Item = (Vec<String>, T)>) -> BTreeMap<Vec<String>, Vec<T>> {
    let mut m: BTreeMap<Vec<String>, Vec<T>> = BTreeMap::new();
    for (ns, v) in items {
        m.entry(ns).or_default().push(v);
    }
    m
}

fn derives(cfg: &Config, default: bool) -> String {
    let mut d = String::from("#[derive(Clone, Copy");
    if cfg.debug {
        d.push_str(", Debug");
    }
    if default {
        d.push_str(", Default");
    }
    d.push_str(")]\n");
    d
}

fn is_defaultable(cx: &Ctx, p: &ParamType) -> bool {
    match p {
        ParamType::Flags | ParamType::Normal { flag: Some(_), .. } => true,
        ParamType::Normal { ty, .. } => {
            let rt = cx.rust_type(ty, Pos::Field);
            matches!(rt.as_str(), "i32" | "i64" | "f64" | "bool" | "[u8; 16]" | "[u8; 32]" | "crate::rt::Bytes<'a>")
                || rt.starts_with("crate::rt::Vector<")
                || rt.starts_with("crate::rt::BareVector<")
        }
    }
}

/// Body shared by constructors and functions: struct definition + read/write impls.
fn emit_struct(cx: &Ctx, out: &mut String, d: &Definition, is_fn: bool) {
    let name = pascal(&d.name);
    let lt =
        cx.lt.contains(&format!("C:{}", d.full_name())) || (is_fn && d.params.iter().any(|p| cx.param_needs_lt(&p.ty)));
    let lt_s = if lt { "<'a>" } else { "" };
    let default = d.params.iter().all(|p| is_defaultable(cx, &p.ty));

    let _ = writeln!(out, "/// `{}#{:08x}`", d.full_name(), d.id);
    out.push_str(&derives(cx.cfg, default));
    let _ = writeln!(out, "pub struct {name}{lt_s} {{");
    for p in &d.params {
        if let ParamType::Normal { ty, flag } = &p.ty {
            let t = cx.rust_type(ty, Pos::Field);
            let t = match flag {
                Some(_) if ty.name == "true" => "bool".to_string(),
                Some(_) => format!("Option<{t}>"),
                None => t,
            };
            let _ = writeln!(out, "    pub {}: {t},", field_ident(&p.name));
        }
    }
    out.push_str("}\n");

    let _ = writeln!(
        out,
        "impl{lt_s} crate::rt::Identifiable for {name}{lt_s} {{ const CONSTRUCTOR_ID: u32 = {:#010x}; }}",
        d.id
    );

    // `new(required...)`: optional fields start as `None` / `false`.
    let mut args = Vec::new();
    let mut inits = Vec::new();
    for p in &d.params {
        if let ParamType::Normal { ty, flag } = &p.ty {
            let f = field_ident(&p.name);
            match flag {
                Some(_) if ty.name == "true" => inits.push(format!("{f}: false")),
                Some(_) => inits.push(format!("{f}: None")),
                None => {
                    args.push(format!("{f}: {}", cx.rust_type(ty, Pos::Field)));
                    inits.push(f);
                }
            }
        }
    }
    let _ = writeln!(
        out,
        "impl{lt_s} {name}{lt_s} {{\n    #[inline]\n    pub fn new({}) -> Self {{ Self {{ {} }} }}\n}}",
        args.join(", "),
        inits.join(", ")
    );

    // ---- write ----
    let mut w = String::new();
    let mut sz = String::from(if is_fn { "4" } else { "0" });
    if is_fn {
        let _ = writeln!(w, "        crate::rt::put_u32(out, {:#010x});", d.id);
    }
    for p in &d.params {
        let f = field_ident(&p.name);
        match &p.ty {
            ParamType::Flags => {
                let _ = write!(w, "        crate::rt::put_u32(out, 0");
                for q in &d.params {
                    if let ParamType::Normal { ty, flag: Some(fl) } = &q.ty
                        && fl.name == p.name
                    {
                        let qf = field_ident(&q.name);
                        if ty.name == "true" {
                            let _ = write!(w, " | if self.{qf} {{ 1 << {} }} else {{ 0 }}", fl.index);
                        } else {
                            let _ = write!(w, " | if self.{qf}.is_some() {{ 1 << {} }} else {{ 0 }}", fl.index);
                        }
                    }
                }
                w.push_str(");\n");
                sz.push_str(" + 4");
            }
            ParamType::Normal { ty, flag: Some(_) } if ty.name == "true" => {}
            ParamType::Normal { flag: Some(_), .. } => {
                let _ = writeln!(w, "        if let Some(v) = &self.{f} {{ crate::rt::TlWrite::write(v, out); }}");
                let _ = write!(sz, " + crate::rt::opt_size(&self.{f})");
            }
            ParamType::Normal { flag: None, .. } => {
                let _ = writeln!(w, "        crate::rt::TlWrite::write(&self.{f}, out);");
                let _ = write!(sz, " + crate::rt::TlWrite::size(&self.{f})");
            }
        }
    }
    let _ = writeln!(
        out,
        "impl{lt_s} crate::rt::TlWrite for {name}{lt_s} {{\n    #[inline]\n    #[allow(unused_variables)]\n    fn write(&self, out: &mut Vec<u8>) {{\n{w}    }}\n    #[inline]\n    fn size(&self) -> usize {{ {sz} }}\n}}"
    );

    if is_fn {
        let ret = cx.rust_type(&d.ty, Pos::Direct).replace("'a", "'r");
        let _ = writeln!(out, "impl{lt_s} crate::rt::RemoteCall for {name}{lt_s} {{ type Return<'r> = {ret}; }}");
        return;
    }

    // ---- read / skip (bare) ----
    let mut rd = String::new();
    let mut sk = String::new();
    let mut fixed: Option<usize> = Some(0);
    let mut fields = Vec::new();
    for p in &d.params {
        let f = field_ident(&p.name);
        let local = format!("v_{}", p.name);
        match &p.ty {
            ParamType::Flags => {
                let _ = writeln!(rd, "        let {local} = r.u32()?;");
                let _ = writeln!(sk, "        let {local} = r.u32()?;");
                fixed = None;
            }
            ParamType::Normal { ty, flag } => {
                let t = cx.rust_type(ty, Pos::Field);
                let fs = match t.as_str() {
                    "i32" | "bool" => Some(4),
                    "i64" | "f64" => Some(8),
                    "[u8; 16]" => Some(16),
                    "[u8; 32]" => Some(32),
                    _ => None,
                };
                fixed = fixed.and_then(|a| fs.map(|b| a + b));
                match flag {
                    Some(fl) if ty.name == "true" => {
                        let _ = writeln!(rd, "        let {local} = v_{} & (1 << {}) != 0;", fl.name, fl.index);
                    }
                    Some(fl) => {
                        let _ = writeln!(
                            rd,
                            "        let {local} = if v_{} & (1 << {}) != 0 {{ Some(<{t} as crate::rt::TlRead>::read(r)?) }} else {{ None }};",
                            fl.name, fl.index
                        );
                        let _ = writeln!(
                            sk,
                            "        if v_{} & (1 << {}) != 0 {{ <{t} as crate::rt::TlRead>::skip(r)?; }}",
                            fl.name, fl.index
                        );
                    }
                    None => {
                        let _ = writeln!(rd, "        let {local} = <{t} as crate::rt::TlRead>::read(r)?;");
                        let _ = writeln!(sk, "        <{t} as crate::rt::TlRead>::skip(r)?;");
                    }
                }
                fields.push(format!("{f}: {local}"));
            }
        }
    }
    let fixed_s = match fixed {
        Some(n) => format!("\n    const FIXED_SIZE: Option<usize> = Some({n});"),
        None => String::new(),
    };
    let _ = writeln!(
        out,
        "impl<'a> crate::rt::TlRead<'a> for {name}{lt_s} {{\n    #[inline]\n    #[allow(unused_variables)]\n    fn read(r: &mut crate::rt::Reader<'a>) -> crate::rt::Result<Self> {{\n{rd}        Ok(Self {{ {} }})\n    }}\n    #[inline]\n    #[allow(unused_variables)]\n    fn skip(r: &mut crate::rt::Reader<'a>) -> crate::rt::Result<()> {{\n{sk}        Ok(())\n    }}{fixed_s}\n}}",
        fields.join(", ")
    );
    let static_s = if lt_s.is_empty() { "" } else { "<'static>" };
    let _ = writeln!(out, "impl crate::rt::View for {name}{static_s} {{ type Of<'a> = {name}{lt_s}; }}");
}

fn emit_enum(cx: &Ctx, out: &mut String, key: &str, ctors: &[&Definition]) {
    let tname = key.rsplit('.').next().unwrap();
    let name = pascal(tname);
    let lt = cx.lt.contains(&format!("T:{key}"));
    let lt_s = if lt { "<'a>" } else { "" };
    let variants = variant_names(tname, ctors);

    let _ = writeln!(out, "/// TL type `{key}`");
    out.push_str(&derives(cx.cfg, false));
    let _ = writeln!(out, "pub enum {name}{lt_s} {{");
    for (v, c) in variants.iter().zip(ctors) {
        let _ = writeln!(out, "    {v}({}),", cx.struct_name(c));
    }
    out.push_str("}\n");

    let mut rd = String::new();
    let mut sk = String::new();
    let mut wr = String::new();
    let mut sz = String::new();
    let mut ids = String::new();
    for (v, c) in variants.iter().zip(ctors) {
        let s = cx.struct_name(c);
        let _ = writeln!(rd, "            {:#010x} => Ok(Self::{v}(<{s} as crate::rt::TlRead>::read(r)?)),", c.id);
        let _ = writeln!(sk, "            {:#010x} => <{s} as crate::rt::TlRead>::skip(r),", c.id);
        let _ = writeln!(
            wr,
            "            Self::{v}(x) => {{ crate::rt::put_u32(out, {:#010x}); crate::rt::TlWrite::write(x, out) }}",
            c.id
        );
        let _ = writeln!(sz, "            Self::{v}(x) => 4 + crate::rt::TlWrite::size(x),");
        let _ = writeln!(ids, "            Self::{v}(_) => {:#010x},", c.id);
    }
    let static_s = if lt { "<'static>" } else { "" };
    let _ = writeln!(out, "impl crate::rt::View for {name}{static_s} {{ type Of<'a> = {name}{lt_s}; }}");
    let _ = writeln!(
        out,
        "impl<'a> crate::rt::TlRead<'a> for {name}{lt_s} {{
    #[inline]
    fn read(r: &mut crate::rt::Reader<'a>) -> crate::rt::Result<Self> {{
        match r.u32()? {{
{rd}            id => Err(crate::rt::Error::UnknownConstructor {{ id, ty: {key:?} }}),
        }}
    }}
    #[inline]
    fn skip(r: &mut crate::rt::Reader<'a>) -> crate::rt::Result<()> {{
        match r.u32()? {{
{sk}            id => Err(crate::rt::Error::UnknownConstructor {{ id, ty: {key:?} }}),
        }}
    }}
}}
impl{lt_s} crate::rt::TlWrite for {name}{lt_s} {{
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {{
        match self {{
{wr}        }}
    }}
    #[inline]
    fn size(&self) -> usize {{
        match self {{
{sz}        }}
    }}
}}
impl{lt_s} {name}{lt_s} {{
    /// Constructor id of the value.
    pub fn constructor_id(&self) -> u32 {{
        match self {{
{ids}        }}
    }}
}}"
    );
}

fn emit_tree<T>(
    out: &mut String,
    groups: &BTreeMap<Vec<String>, Vec<T>>,
    gate: impl Fn(&[String]) -> Option<String>,
    mut item: impl FnMut(&mut String, &T),
) {
    for (ns, items) in groups {
        if let Some(g) = gate(ns) {
            out.push_str(&g);
        }
        for n in ns {
            let _ = writeln!(out, "pub mod {n} {{");
        }
        for it in items {
            item(out, it);
        }
        for _ in ns {
            out.push_str("}\n");
        }
    }
}

/// Generate the module body for a schema.
pub fn generate(defs: &[Definition], cfg: &Config) -> String {
    let cx = Ctx::new(cfg, defs);
    let mut out = String::with_capacity(4 << 20);
    out.push_str("// @generated by tl-gen. Do not edit.\n");

    // types
    out.push_str("#[allow(clippy::all, non_camel_case_types, non_snake_case)]\npub mod types {\n");
    let mut ctor_groups = by_ns(cx.ctors.values().map(|d| (d.namespace.clone(), *d)));
    for v in ctor_groups.values_mut() {
        v.sort_by(|a, b| a.name.cmp(&b.name));
    }
    emit_tree(&mut out, &ctor_groups, |_| None, |o, d| emit_struct(&cx, o, d, false));
    out.push_str("}\n");

    // enums
    out.push_str("#[allow(clippy::all, non_camel_case_types, non_snake_case)]\npub mod enums {\n");
    let enum_groups = by_ns(cx.types.iter().map(|(k, v)| {
        let mut parts: Vec<String> = k.split('.').map(str::to_string).collect();
        parts.pop();
        (parts, (k.clone(), v.clone()))
    }));
    emit_tree(&mut out, &enum_groups, |_| None, |o, (k, v)| emit_enum(&cx, o, k, v));
    out.push_str("}\n");

    // functions
    out.push_str("#[allow(clippy::all, non_camel_case_types, non_snake_case)]\npub mod functions {\n");
    let fn_groups = by_ns(defs.iter().filter(|d| d.category == Category::Function).map(|d| (d.namespace.clone(), d)));
    let prefix = cfg.feature_prefix;
    emit_tree(
        &mut out,
        &fn_groups,
        |ns| match (prefix, ns.first()) {
            (Some(p), Some(n)) => Some(format!("#[cfg(feature = \"{p}{n}\")]\n")),
            _ => None,
        },
        |o, d| emit_struct(&cx, o, d, true),
    );
    out.push_str("}\n");

    // name table for diagnostics
    out.push_str("/// TL name of a constructor id, for logs.\npub fn name_of(id: u32) -> Option<&'static str> {\n    match id {\n");
    let mut seen = HashSet::new();
    for d in defs {
        if seen.insert(d.id) {
            let _ = writeln!(out, "        {:#010x} => Some({:?}),", d.id, d.full_name());
        }
    }
    out.push_str("        _ => None,\n    }\n}\n");
    out
}

/// Namespaces of the functions of a schema (for feature lists).
pub fn function_namespaces(defs: &[Definition]) -> Vec<String> {
    let mut v: Vec<String> =
        defs.iter().filter(|d| d.category == Category::Function).filter_map(|d| d.namespace.first().cloned()).collect();
    v.sort();
    v.dedup();
    v
}
