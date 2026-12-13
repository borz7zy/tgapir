//! Telegram TL types, generated at build time from `schema/*.tl`.
//!
//! - [`api`]: the Telegram API (`telegram_api.tl`), layer [`LAYER`];
//! - [`mtproto`]: MTProto service messages and the key exchange (`mtproto_api.tl`);
//! - [`rt`]: the zero-copy runtime the generated code is built on.
//!
//! Every generated type is `Copy` and borrows from its input: reading walks the buffer
//! once and keeps object fields as [`rt::Obj`] slices that decode on demand.

#![allow(clippy::too_many_arguments, clippy::large_enum_variant)]

pub mod rt;

include!(concat!(env!("OUT_DIR"), "/layer.rs"));

/// The Telegram API schema.
pub mod api {
    include!(concat!(env!("OUT_DIR"), "/api.rs"));
}

/// MTProto service schema.
pub mod mtproto {
    include!(concat!(env!("OUT_DIR"), "/mtproto.rs"));
}

pub use rt::{Bytes, Error, Identifiable, Obj, RawObject, Reader, RemoteCall, TlRead, TlWrite, Vector, View};
