//! Java code generator: one `Api.java` with a nested class per type, constructor and
//! function, in the style of the official Android client (`Api.User`, `Api.TL_user`,
//! `Api.TL_messages_sendMessage`).
//!
//! The runtime it needs (`TlObject`, `TlFunction`, `TlReader`, `TlWriter`,
//! `TlException`) is hand-written in the same package. Flags fields are not exposed:
//! `serialize` computes them from the optional fields (`null` = absent, `true`-flags
//! are `boolean`).

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use tl_parser::{Category, Definition, ParamType, Type};

pub struct JavaConfig<'a> {
    pub package: &'a str,
    /// Name of the outer class, e.g. `Api`.
    pub class: &'a str,
    pub layer: i32,
}

const KEYWORDS: &[&str] = &[
    "abstract",
    "assert",
    "boolean",
    "break",
    "byte",
    "case",
    "catch",
    "char",
    "class",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extends",
    "final",
    "finally",
    "float",
    "for",
    "goto",
    "if",
    "implements",
    "import",
    "instanceof",
    "int",
    "interface",
    "long",
    "native",
    "new",
    "package",
    "private",
    "protected",
    "public",
    "return",
    "short",
    "static",
    "strictfp",
    "super",
    "switch",
    "synchronized",
    "this",
    "throw",
    "throws",
    "transient",
    "try",
    "void",
    "volatile",
    "while",
    "true",
    "false",
    "null",
    "_",
];

/// Class names the generated code uses unqualified.
const RESERVED: &[&str] = &[
    "String",
    "Integer",
    "Long",
    "Double",
    "Boolean",
    "Object",
    "Override",
    "SuppressWarnings",
    "TlObject",
    "TlFunction",
    "TlReader",
    "TlWriter",
    "TlException",
];

fn camel(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut up = false;
    for c in name.chars() {
        if c == '_' {
            up = !out.is_empty();
        } else if up {
            out.extend(c.to_uppercase());
            up = false;
        } else {
            out.push(c);
        }
    }
    if KEYWORDS.contains(&out.as_str()) {
        out.push('_');
    }
    out
}

/// `messages.Dialogs` -> `messages_Dialogs`, `User` -> `User`.
fn type_class(t: &Type) -> String {
    let mut s = String::new();
    for ns in &t.namespace {
        s.push_str(ns);
        s.push('_');
    }
    s.push_str(&t.name);
    s
}

/// `messages.sendMessage` -> `TL_messages_sendMessage`.
fn def_class(d: &Definition) -> String {
    let mut s = String::from("TL_");
    for ns in &d.namespace {
        s.push_str(ns);
        s.push('_');
    }
    s.push_str(&d.name);
    s
}

fn is_vector(t: &Type) -> bool {
    t.namespace.is_empty() && (t.name == "Vector" || t.name == "vector")
}

fn primitive_array(t: &Type) -> Option<&'static str> {
    if !t.namespace.is_empty() {
        return None;
    }
    match t.name.as_str() {
        "int" => Some("int[]"),
        "long" => Some("long[]"),
        "double" => Some("double[]"),
        _ => None,
    }
}

struct Gen<'a> {
    /// Generic parameter of the definition being generated (`X`).
    generic: Option<&'a str>,
}

impl Gen<'_> {
    /// Java type of a value of TL type `t`. `boxed`: a reference type is required.
    fn jtype(&self, t: &Type, boxed: bool) -> String {
        if t.generic_ref {
            return format!("TlFunction<{}>", t.name);
        }
        if is_vector(t) {
            let inner = t.generic_arg.as_deref().expect("vector argument");
            return match primitive_array(inner) {
                Some(a) => a.to_string(),
                None => format!("java.util.List<{}>", self.jtype(inner, true)),
            };
        }
        if t.namespace.is_empty() {
            let prim = match t.name.as_str() {
                "int" | "#" => Some(("int", "Integer")),
                "long" => Some(("long", "Long")),
                "double" => Some(("double", "Double")),
                "Bool" | "true" | "True" => Some(("boolean", "Boolean")),
                _ => None,
            };
            if let Some((p, b)) = prim {
                return if boxed { b } else { p }.to_string();
            }
            match t.name.as_str() {
                "string" => return "String".into(),
                "bytes" | "int128" | "int256" => return "byte[]".into(),
                _ => {}
            }
            if Some(t.name.as_str()) == self.generic {
                return t.name.clone();
            }
        }
        type_class(t)
    }

    /// Expression reading a value of type `t` from `r`.
    fn read_expr(&self, t: &Type) -> String {
        if t.generic_ref {
            return format!("(TlFunction<{}>) readFunction(r)", t.name);
        }
        if is_vector(t) {
            let inner = t.generic_arg.as_deref().unwrap();
            let bare = t.name == "vector";
            if let Some(a) = primitive_array(inner) {
                let m = match a {
                    "int[]" => "Int",
                    "long[]" => "Long",
                    _ => "Double",
                };
                return format!("r.read{}{m}Vector()", if bare { "Bare" } else { "" });
            }
            return format!("r.read{}Vector({})", if bare { "Bare" } else { "" }, self.item_reader(inner));
        }
        if t.namespace.is_empty() {
            match t.name.as_str() {
                "int" => return "r.readInt()".into(),
                "long" => return "r.readLong()".into(),
                "double" => return "r.readDouble()".into(),
                "Bool" => return "r.readBool()".into(),
                "string" => return "r.readString()".into(),
                "bytes" => return "r.readBytes()".into(),
                "int128" => return "r.readInt128()".into(),
                "int256" => return "r.readInt256()".into(),
                "true" => return "true".into(),
                _ => {}
            }
        }
        format!("{}.read(r)", type_class(t))
    }

    /// `TlReader.Item` for vector elements.
    fn item_reader(&self, t: &Type) -> String {
        if is_vector(t) || t.generic_ref {
            return format!("rr -> {}", self.read_expr(t).replace("r.", "rr.").replace("(r)", "(rr)"));
        }
        if t.namespace.is_empty() {
            let m = match t.name.as_str() {
                "int" => Some("readInt"),
                "long" => Some("readLong"),
                "double" => Some("readDouble"),
                "Bool" => Some("readBool"),
                "string" => Some("readString"),
                "bytes" => Some("readBytes"),
                "int128" => Some("readInt128"),
                "int256" => Some("readInt256"),
                _ => None,
            };
            if let Some(m) = m {
                return format!("TlReader::{m}");
            }
        }
        format!("{}::read", type_class(t))
    }

    /// Statement writing `v` of type `t` to `w`.
    fn write_stmt(&self, t: &Type, v: &str) -> String {
        if t.generic_ref {
            return format!("{v}.serialize(w);");
        }
        if is_vector(t) {
            let inner = t.generic_arg.as_deref().unwrap();
            let bare = if t.name == "vector" { "Bare" } else { "" };
            if let Some(a) = primitive_array(inner) {
                let m = match a {
                    "int[]" => "Int",
                    "long[]" => "Long",
                    _ => "Double",
                };
                return format!("w.write{bare}{m}Vector({v});");
            }
            return format!("w.write{bare}Vector({v}, {});", self.item_writer(inner));
        }
        if t.namespace.is_empty() {
            let m = match t.name.as_str() {
                "int" => Some("writeInt"),
                "long" => Some("writeLong"),
                "double" => Some("writeDouble"),
                "Bool" => Some("writeBool"),
                "string" => Some("writeString"),
                "bytes" => Some("writeBytes"),
                "int128" => Some("writeInt128"),
                "int256" => Some("writeInt256"),
                "true" => return String::new(),
                _ => None,
            };
            if let Some(m) = m {
                return format!("w.{m}({v});");
            }
        }
        format!("{v}.serialize(w);")
    }

    fn item_writer(&self, t: &Type) -> String {
        if is_vector(t) {
            let s = self.write_stmt(t, "v").replace("w.", "ww.");
            return format!("(ww, v) -> {}", s.trim_end_matches(';'));
        }
        if t.namespace.is_empty() {
            let m = match t.name.as_str() {
                "int" => Some("writeInt"),
                "long" => Some("writeLong"),
                "double" => Some("writeDouble"),
                "Bool" => Some("writeBool"),
                "string" => Some("writeString"),
                "bytes" => Some("writeBytes"),
                "int128" => Some("writeInt128"),
                "int256" => Some("writeInt256"),
                _ => None,
            };
            if let Some(m) = m {
                return format!("TlWriter::{m}");
            }
        }
        "TlWriter::writeObject".into()
    }
}

/// A field: Java name, TL type, flag (flags field, bit).
type Field<'a> = (String, &'a Type, Option<(&'a str, u32)>);

fn fields(d: &Definition) -> Vec<Field<'_>> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for p in &d.params {
        if let ParamType::Normal { ty, flag } = &p.ty {
            let mut n = camel(&p.name);
            while !seen.insert(n.clone()) {
                n.push('_');
            }
            out.push((n, ty, flag.as_ref().map(|f| (f.name.as_str(), f.index))));
        }
    }
    out
}

fn is_true(t: &Type) -> bool {
    t.namespace.is_empty() && t.name == "true"
}

fn emit_body(out: &mut String, d: &Definition, g: &Gen, class: &str, generic_decl: &str) {
    let flds = fields(d);
    for (n, ty, flag) in &flds {
        let jt = if is_true(ty) { "boolean".into() } else { g.jtype(ty, flag.is_some()) };
        let _ = writeln!(out, "        public {jt} {n};");
    }
    let _ = writeln!(out, "\n        @Override public int constructor() {{ return CONSTRUCTOR; }}\n");

    // serialize
    let _ = writeln!(out, "        @Override public void serialize(TlWriter w) {{");
    let flag_names: Vec<&str> =
        d.params.iter().filter_map(|p| matches!(p.ty, ParamType::Flags).then_some(p.name.as_str())).collect();
    for f in &flag_names {
        let _ = writeln!(out, "            int _{f} = 0;");
        for (n, ty, flag) in &flds {
            if let Some((fname, bit)) = flag
                && fname == f
            {
                let cond = if is_true(ty) { format!("this.{n}") } else { format!("this.{n} != null") };
                let _ = writeln!(out, "            if ({cond}) _{f} |= 0x{:x};", 1u32 << bit);
            }
        }
    }
    let _ = writeln!(out, "            w.writeInt(CONSTRUCTOR);");
    let mut fi = 0;
    for p in &d.params {
        match &p.ty {
            ParamType::Flags => {
                let _ = writeln!(out, "            w.writeInt(_{});", p.name);
            }
            ParamType::Normal { ty, flag } => {
                let (n, _, _) = &flds[fi];
                fi += 1;
                let stmt = g.write_stmt(ty, &format!("this.{n}"));
                if stmt.is_empty() {
                    continue;
                }
                match flag {
                    Some(f) => {
                        let _ = writeln!(out, "            if ((_{} & 0x{:x}) != 0) {stmt}", f.name, 1u32 << f.index);
                    }
                    None => {
                        let _ = writeln!(out, "            {stmt}");
                    }
                }
            }
        }
    }
    let _ = writeln!(out, "        }}\n");

    // readBody
    let unchecked = if d.params.iter().any(|p| matches!(&p.ty, ParamType::Normal { ty, .. } if ty.generic_ref)) {
        "@SuppressWarnings(\"unchecked\") "
    } else {
        ""
    };
    let _ = writeln!(out, "        {unchecked}static {generic_decl}{class} readBody(TlReader r) {{");
    let _ = writeln!(out, "            {class} o = new {class}();");
    let mut fi = 0;
    for p in &d.params {
        match &p.ty {
            ParamType::Flags => {
                let _ = writeln!(out, "            int _{} = r.readInt();", p.name);
            }
            ParamType::Normal { ty, flag } => {
                let (n, _, _) = &flds[fi];
                fi += 1;
                match flag {
                    Some(f) if is_true(ty) => {
                        let _ = writeln!(out, "            o.{n} = (_{} & 0x{:x}) != 0;", f.name, 1u32 << f.index);
                    }
                    Some(f) => {
                        let _ = writeln!(
                            out,
                            "            if ((_{} & 0x{:x}) != 0) o.{n} = {};",
                            f.name,
                            1u32 << f.index,
                            g.read_expr(ty)
                        );
                    }
                    None if is_true(ty) => {
                        let _ = writeln!(out, "            o.{n} = true;");
                    }
                    None => {
                        let _ = writeln!(out, "            o.{n} = {};", g.read_expr(ty));
                    }
                }
            }
        }
    }
    let _ = writeln!(out, "            return o;\n        }}");
}

pub fn generate_java(defs: &[Definition], cfg: &JavaConfig) -> String {
    let mut types: BTreeMap<String, Vec<&Definition>> = BTreeMap::new();
    let mut functions = Vec::new();
    for d in defs {
        match d.category {
            Category::Type => types.entry(type_class(&d.ty)).or_default().push(d),
            Category::Function => functions.push(d),
        }
    }
    // Boxed types referenced but never defined still get a class, so the code compiles.
    let mut referenced = HashSet::new();
    fn walk(t: &Type, set: &mut HashSet<String>, generic: &[String]) {
        if let Some(a) = &t.generic_arg {
            walk(a, set, generic);
            return;
        }
        if t.generic_ref || t.bare || generic.contains(&t.name) {
            return;
        }
        if t.namespace.is_empty() && matches!(t.name.as_str(), "Bool" | "True" | "Vector") {
            return;
        }
        set.insert(type_class(t));
    }
    for d in defs {
        for p in &d.params {
            if let ParamType::Normal { ty, .. } = &p.ty {
                walk(ty, &mut referenced, &d.generic_params);
            }
        }
        if d.category == Category::Function {
            walk(&d.ty, &mut referenced, &d.generic_params);
        }
    }
    for r in referenced {
        types.entry(r).or_default();
    }

    let mut names = HashSet::new();
    for n in types.keys() {
        assert!(!RESERVED.contains(&n.as_str()), "type class `{n}` clashes with a name the generated code uses");
        assert!(names.insert(n.clone()));
    }
    for d in defs {
        assert!(names.insert(def_class(d)), "duplicate class name `{}`", def_class(d));
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Generated by tl-gen from telegram_api.tl (layer {}). Do not edit.\npackage {};\n",
        cfg.layer, cfg.package
    );
    let _ = writeln!(out, "@SuppressWarnings({{\"unused\", \"SpellCheckingInspection\"}})");
    let _ = writeln!(out, "public final class {} {{\n    private {0}() {{}}\n", cfg.class);
    let _ = writeln!(out, "    public static final int LAYER = {};\n", cfg.layer);

    let g = Gen { generic: None };
    for (tname, ctors) in &types {
        let _ = writeln!(out, "    public static abstract class {tname} extends TlObject {{");
        let _ = writeln!(out, "        public static {tname} read(TlReader r) {{");
        let _ = writeln!(out, "            int id = r.readInt();");
        if !ctors.is_empty() {
            let _ = writeln!(out, "            switch (id) {{");
            for c in ctors {
                let cls = def_class(c);
                let _ = writeln!(out, "                case {cls}.CONSTRUCTOR: return {cls}.readBody(r);");
            }
            let _ = writeln!(out, "            }}");
        }
        let _ = writeln!(out, "            throw TlException.unknown(id, \"{tname}\");\n        }}\n    }}\n");
    }

    for ctors in types.values() {
        for d in ctors {
            let cls = def_class(d);
            let _ = writeln!(out, "    /** {} */", d.full_name());
            let _ = writeln!(out, "    public static final class {cls} extends {} {{", type_class(&d.ty));
            let _ = writeln!(out, "        public static final int CONSTRUCTOR = 0x{:08x};", d.id);
            emit_body(&mut out, d, &g, &cls, "");
            let _ = writeln!(out, "    }}\n");
        }
    }

    for d in &functions {
        let cls = def_class(d);
        let generic = d.generic_params.first().map(String::as_str);
        let g = Gen { generic };
        let ret = g.jtype(&d.ty, true);
        let (decl, cls_ref, static_decl) = match generic {
            Some(x) => (format!("{cls}<{x}>"), format!("{cls}<{x}>"), format!("<{x}> ")),
            None => (cls.clone(), cls.clone(), String::new()),
        };
        let _ = writeln!(out, "    /** {} */", d.full_name());
        let _ = writeln!(out, "    public static final class {decl} extends TlFunction<{ret}> {{");
        let _ = writeln!(out, "        public static final int CONSTRUCTOR = 0x{:08x};", d.id);
        emit_body(&mut out, d, &g, &cls_ref, &static_decl);
        let read = if Some(d.ty.name.as_str()) == generic && d.ty.namespace.is_empty() {
            let q = d
                .params
                .iter()
                .find(|p| matches!(&p.ty, ParamType::Normal { ty, .. } if ty.generic_ref))
                .map(|p| camel(&p.name))
                .expect("generic function without a query");
            format!("this.{q}.readResult(r)")
        } else {
            g.read_expr(&d.ty)
        };
        let _ = writeln!(out, "\n        @Override public {ret} readResult(TlReader r) {{ return {read}; }}");
        let _ = writeln!(out, "    }}\n");
    }

    // Dispatch by constructor id, for logs, tests and unsolicited objects.
    let _ = writeln!(out, "    /** Any constructor of a type. */");
    let _ = writeln!(out, "    public static TlObject readObject(TlReader r) {{");
    let _ = writeln!(out, "        int id = r.readInt();\n        switch (id) {{");
    for ctors in types.values() {
        for d in ctors {
            let cls = def_class(d);
            let _ = writeln!(out, "            case {cls}.CONSTRUCTOR: return {cls}.readBody(r);");
        }
    }
    let _ = writeln!(out, "        }}\n        throw TlException.unknown(id, \"object\");\n    }}\n");

    let _ = writeln!(out, "    /** Any function (a request). */");
    let _ = writeln!(out, "    public static TlFunction<?> readFunction(TlReader r) {{");
    let _ = writeln!(out, "        int id = r.readInt();\n        switch (id) {{");
    for d in &functions {
        let cls = def_class(d);
        let _ = writeln!(out, "            case {cls}.CONSTRUCTOR: return {cls}.readBody(r);");
    }
    let _ = writeln!(out, "        }}\n        throw TlException.unknown(id, \"function\");\n    }}\n");

    let _ = writeln!(out, "    /** TL name of a constructor or function id, or null. */");
    let _ = writeln!(out, "    public static String nameOf(int id) {{\n        switch (id) {{");
    let mut seen = HashSet::new();
    for d in defs {
        if seen.insert(d.id) {
            let _ = writeln!(out, "            case 0x{:08x}: return \"{}\";", d.id, d.full_name());
        }
    }
    let _ = writeln!(out, "            case 0x997275b5: return \"boolTrue\";");
    let _ = writeln!(out, "            case 0xbc799737: return \"boolFalse\";");
    let _ = writeln!(out, "            case 0x1cb5c415: return \"vector\";");
    let _ = writeln!(out, "        }}\n        return null;\n    }}\n}}");
    out
}
