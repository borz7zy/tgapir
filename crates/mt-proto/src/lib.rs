//! Sans-IO MTProto 2.0: transports, authorization key exchange and sessions.
//!
//! Nothing here performs I/O or reads clocks; the runtime (`mt-net`) feeds bytes and
//! time in and takes packets and events out. No state is persisted: auth keys, salts
//! and time offsets come in through constructors and go out through events.

pub mod buf;
pub mod faketls;
pub mod gzip;
pub mod handshake;
pub mod session;
pub mod transport;

pub use buf::{BufMut, Bytes};
pub use handshake::{Handshake, HandshakeError, HandshakeResult, KeyKind};
pub use session::{Clock, Event, InitParams, RequestId, Session, SessionError};
pub use transport::{Framing, Transport, TransportConfig, TransportError};
