//! Permanent auth keys shared by the reactor threads.
//!
//! Touched only when a connection starts or a key is created (cold path), so a mutex
//! is fine. It guarantees one key exchange per datacenter even when several threads
//! need the key at once.

use std::collections::HashMap;
use std::sync::Mutex;

use mt_crypto::AuthKey;

#[derive(Clone)]
pub(crate) struct KeyInfo {
    pub key: AuthKey,
    pub salt: i64,
    pub time_offset: i32,
}

// Holds a key on a cold path; boxing would only add an allocation.
#[allow(clippy::large_enum_variant)]
enum Slot {
    Ready(KeyInfo),
    /// A thread is running the key exchange.
    Creating(usize),
}

// Holds a key on a cold path; boxing would only add an allocation.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Lookup {
    Ready(KeyInfo),
    /// The caller must create the key (it now owns the slot).
    Create,
    /// Another thread is creating it; wait for `KeyChanged`.
    Wait,
}

#[derive(Default)]
pub(crate) struct Keys {
    map: Mutex<HashMap<i32, Slot>>,
}

impl Keys {
    pub fn insert(&self, dc: i32, info: KeyInfo) {
        self.map.lock().unwrap().insert(dc, Slot::Ready(info));
    }

    pub fn lookup(&self, dc: i32, worker: usize) -> Lookup {
        let mut m = self.map.lock().unwrap();
        match m.get(&dc) {
            Some(Slot::Ready(k)) => Lookup::Ready(k.clone()),
            Some(Slot::Creating(w)) if *w != worker => Lookup::Wait,
            _ => {
                m.insert(dc, Slot::Creating(worker));
                Lookup::Create
            }
        }
    }

    /// Give up a key exchange this worker owned.
    pub fn abandon(&self, dc: i32, worker: usize) {
        let mut m = self.map.lock().unwrap();
        if matches!(m.get(&dc), Some(Slot::Creating(w)) if *w == worker) {
            m.remove(&dc);
        }
    }

    /// Drop a key (rejected by the server). Returns whether it was there.
    pub fn remove(&self, dc: i32, key_id: Option<u64>) -> bool {
        let mut m = self.map.lock().unwrap();
        match m.get(&dc) {
            Some(Slot::Ready(k)) if key_id.is_none_or(|id| id == k.key.id_u64()) => {
                m.remove(&dc);
                true
            }
            _ => false,
        }
    }
}
