//! Parser for the TL schema language used by Telegram (`*.tl` files).
//!
//! Produces a flat list of [`Definition`]s (constructors and functions). Built-in
//! types (`int`, `long`, `vector`, `int128`, ...) are recognised and skipped.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    Type,
    Function,
}

/// A reference to a type, as written in a parameter or the result of a definition.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Type {
    pub namespace: Vec<String>,
    pub name: String,
    /// Bare type: starts with a lowercase letter or is written with `%`.
    pub bare: bool,
    /// `!X`: the generic parameter of the definition, serialized as a boxed object.
    pub generic_ref: bool,
    /// `Vector<T>`: the argument.
    pub generic_arg: Option<Box<Type>>,
}

impl Type {
    pub fn full_name(&self) -> String {
        let mut s = String::new();
        for ns in &self.namespace {
            s.push_str(ns);
            s.push('.');
        }
        s.push_str(&self.name);
        s
    }

    fn parse(text: &str) -> Result<Self, ParseError> {
        let (generic_ref, text) = match text.strip_prefix('!') {
            Some(t) => (true, t),
            None => (false, text),
        };
        let (percent, text) = match text.strip_prefix('%') {
            Some(t) => (true, t),
            None => (false, text),
        };
        let (head, generic_arg) = match text.find('<') {
            Some(lt) => {
                let inner = text[lt + 1..]
                    .strip_suffix('>')
                    .ok_or_else(|| ParseError::new(format!("unterminated generic in `{text}`")))?;
                (&text[..lt], Some(Box::new(Type::parse(inner)?)))
            }
            None => (text, None),
        };
        if head.is_empty() {
            return Err(ParseError::new(format!("empty type in `{text}`")));
        }
        let mut parts: Vec<&str> = head.split('.').collect();
        let name = parts.pop().unwrap().to_string();
        let bare = percent || name.chars().next().is_some_and(|c| c.is_ascii_lowercase());
        Ok(Type { namespace: parts.into_iter().map(str::to_string).collect(), name, bare, generic_ref, generic_arg })
    }
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.generic_ref {
            f.write_str("!")?;
        }
        f.write_str(&self.full_name())?;
        if let Some(arg) = &self.generic_arg {
            write!(f, "<{arg}>")?;
        }
        Ok(())
    }
}

/// `flags.N?` / `flags2.N?` condition of a parameter.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Flag {
    pub name: String,
    pub index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ParamType {
    /// `flags:#`: a bit field, computed from the optional parameters when serializing.
    Flags,
    Normal {
        ty: Type,
        flag: Option<Flag>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Parameter {
    pub name: String,
    pub ty: ParamType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Definition {
    pub namespace: Vec<String>,
    pub name: String,
    pub id: u32,
    /// `true` if the id was written in the schema, `false` if computed.
    pub explicit_id: bool,
    pub generic_params: Vec<String>,
    pub params: Vec<Parameter>,
    pub ty: Type,
    pub category: Category,
}

impl Definition {
    pub fn full_name(&self) -> String {
        let mut s = self.namespace.join(".");
        if !s.is_empty() {
            s.push('.');
        }
        s.push_str(&self.name);
        s
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

impl ParseError {
    fn new(message: String) -> Self {
        ParseError { line: 0, message }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for ParseError {}

const BUILTIN: &[&str] = &[
    "int",
    "long",
    "double",
    "string",
    "bytes",
    "int128",
    "int256",
    "vector",
    "true",
    "boolFalse",
    "boolTrue",
    "Vector",
];

/// Whether a definition name is a built-in that has native support.
pub fn is_builtin(name: &str) -> bool {
    BUILTIN.contains(&name)
}

/// Options for [`parse_schema`].
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Drop definitions without an explicit `#id` (pseudo-definitions in tdlib's schema).
    pub require_explicit_id: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options { require_explicit_id: true }
    }
}

/// Parse a whole schema file.
pub fn parse_schema(src: &str, opts: Options) -> Result<Vec<Definition>, ParseError> {
    let mut out = Vec::new();
    let mut category = Category::Type;
    let mut pending = String::new();
    let mut pending_line = 0;

    for (lineno, raw) in src.lines().enumerate() {
        let line = match raw.find("//") {
            Some(i) => &raw[..i],
            None => raw,
        }
        .trim();
        if line.is_empty() {
            continue;
        }
        if line == "---functions---" {
            category = Category::Function;
            continue;
        }
        if line == "---types---" {
            category = Category::Type;
            continue;
        }
        if pending.is_empty() {
            pending_line = lineno + 1;
        } else {
            pending.push(' ');
        }
        pending.push_str(line);
        while let Some(end) = pending.find(';') {
            let def: String = pending[..end].to_string();
            pending.drain(..=end);
            let def = def.trim();
            if def.is_empty() {
                continue;
            }
            match parse_definition(def, category) {
                Ok(Some(d)) => {
                    let pseudo = d.category == Category::Function && d.ty.name == "Error";
                    if !pseudo && (!opts.require_explicit_id || d.explicit_id) {
                        out.push(d);
                    }
                }
                Ok(None) => {}
                Err(mut e) => {
                    e.line = pending_line;
                    return Err(e);
                }
            }
            pending_line = lineno + 1;
        }
    }
    if !pending.trim().is_empty() {
        return Err(ParseError { line: pending_line, message: "unterminated definition".into() });
    }
    Ok(out)
}

/// Parse one definition without the trailing `;`. Returns `None` for built-ins.
pub fn parse_definition(def: &str, category: Category) -> Result<Option<Definition>, ParseError> {
    let (left, right) = def.split_once('=').ok_or_else(|| ParseError::new(format!("missing `=` in `{def}`")))?;
    let mut tokens = left.split_whitespace();
    let head = tokens.next().ok_or_else(|| ParseError::new("empty definition".into()))?;
    let (full_name, id) = match head.split_once('#') {
        Some((n, id)) => {
            let id = u32::from_str_radix(id, 16).map_err(|_| ParseError::new(format!("bad id `{id}` in `{def}`")))?;
            (n, Some(id))
        }
        None => (head, None),
    };
    let mut ns: Vec<&str> = full_name.split('.').collect();
    let name = ns.pop().unwrap();
    if ns.is_empty() && is_builtin(name) {
        return Ok(None);
    }

    let mut generic_params = Vec::new();
    let mut params = Vec::new();
    for tok in tokens {
        if let Some(inner) = tok.strip_prefix('{') {
            let inner = inner.strip_suffix('}').ok_or_else(|| ParseError::new(format!("bad generic `{tok}`")))?;
            let (gname, _) = inner.split_once(':').ok_or_else(|| ParseError::new(format!("bad generic `{tok}`")))?;
            generic_params.push(gname.to_string());
            continue;
        }
        let (pname, pty) =
            tok.split_once(':').ok_or_else(|| ParseError::new(format!("bad parameter `{tok}` in `{def}`")))?;
        let ty = if pty == "#" {
            ParamType::Flags
        } else if let Some((cond, rest)) = pty.split_once('?') {
            let (fname, idx) = cond.split_once('.').ok_or_else(|| ParseError::new(format!("bad flag `{cond}`")))?;
            let index = idx.parse().map_err(|_| ParseError::new(format!("bad flag index `{cond}`")))?;
            ParamType::Normal { ty: Type::parse(rest)?, flag: Some(Flag { name: fname.to_string(), index }) }
        } else {
            ParamType::Normal { ty: Type::parse(pty)?, flag: None }
        };
        params.push(Parameter { name: pname.to_string(), ty });
    }

    let right = right.trim();
    let mut rt = right.split_whitespace();
    let ty = Type::parse(rt.next().ok_or_else(|| ParseError::new("missing result type".into()))?)?;

    let (id, explicit_id) = match id {
        Some(id) => (id, true),
        None => (compute_id(def), false),
    };
    Ok(Some(Definition {
        namespace: ns.into_iter().map(str::to_string).collect(),
        name: name.to_string(),
        id,
        explicit_id,
        generic_params,
        params,
        ty,
        category,
    }))
}

/// CRC32 of the normalized definition, as the TL compiler computes it.
pub fn compute_id(def: &str) -> u32 {
    let def = match def.find(';') {
        Some(i) => &def[..i],
        None => def,
    };
    let mut tokens = def.split_whitespace();
    let mut norm = String::with_capacity(def.len());
    if let Some(head) = tokens.next() {
        norm.push_str(head.split('#').next().unwrap());
    }
    for tok in tokens {
        // `name:flags.N?true` parameters were added without changing ids: they are not hashed.
        if is_true_flag(tok) {
            continue;
        }
        norm.push(' ');
        norm.push_str(tok);
    }
    let norm = norm
        .replace(":bytes ", ":string ")
        .replace("?bytes ", "?string ")
        .replace('<', " ")
        .replace(['>', '{', '}'], "");
    let norm = norm.split_whitespace().collect::<Vec<_>>().join(" ");
    crc32fast::hash(norm.as_bytes())
}

fn is_true_flag(tok: &str) -> bool {
    tok.split_once(':')
        .and_then(|(_, t)| t.strip_suffix("?true"))
        .is_some_and(|cond| cond.starts_with("flags") && cond.contains('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flags_and_generics() {
        let d = parse_definition("invokeWithLayer#da9b0d0d {X:Type} layer:int query:!X = X", Category::Function)
            .unwrap()
            .unwrap();
        assert_eq!(d.id, 0xda9b0d0d);
        assert_eq!(d.generic_params, vec!["X"]);
        assert!(matches!(&d.params[1].ty, ParamType::Normal { ty, .. } if ty.generic_ref));

        let d = parse_definition(
            "messages.dialogs#15ba6c40 dialogs:Vector<Dialog> users:flags2.3?Vector<User> = messages.Dialogs",
            Category::Type,
        )
        .unwrap()
        .unwrap();
        assert_eq!(d.namespace, vec!["messages"]);
        assert_eq!(d.ty.namespace, vec!["messages"]);
        match &d.params[1].ty {
            ParamType::Normal { ty, flag: Some(f) } => {
                assert_eq!(f.name, "flags2");
                assert_eq!(f.index, 3);
                assert_eq!(ty.generic_arg.as_ref().unwrap().name, "User");
            }
            _ => panic!(),
        }
    }

    #[test]
    fn builtins_skipped() {
        assert!(parse_definition("int128 4*[ int ] = Int128", Category::Type).unwrap().is_none());
        assert!(parse_definition("vector {t:Type} # [ t ] = Vector t", Category::Type).unwrap().is_none());
    }

    #[test]
    fn computed_id() {
        assert_eq!(compute_id("inputPeerEmpty = InputPeer"), 0x7f3b18ea);
        assert_eq!(
            compute_id(
                "resPQ nonce:int128 server_nonce:int128 pq:string server_public_key_fingerprints:Vector long = ResPQ"
            ),
            0x05162463
        );
    }

    fn schema(name: &str) -> String {
        std::fs::read_to_string(format!("{}/../../schema/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    #[test]
    fn full_schemas() {
        for (file, min) in [("telegram_api.tl", 2000), ("mtproto_api.tl", 30)] {
            let src = schema(file);
            let defs = parse_schema(&src, Options::default()).unwrap();
            assert!(defs.len() > min, "{file}: {}", defs.len());
            // The computed CRC must agree with the written id for almost all definitions.
            let mut mismatches = 0;
            for line in src.lines() {
                let line = line.trim();
                if line.starts_with("//") || !line.contains('#') || !line.ends_with(';') {
                    continue;
                }
                let head = line.split_whitespace().next().unwrap();
                let Some((_, id)) = head.split_once('#') else { continue };
                let Ok(id) = u32::from_str_radix(id, 16) else { continue };
                if compute_id(line) != id {
                    mismatches += 1;
                }
            }
            assert!(mismatches <= 10, "{file}: {mismatches} crc mismatches");
        }
    }
}
