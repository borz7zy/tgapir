//! Built-in datacenter addresses (as in the official clients).

use crate::DcOption;

const PROD: &[(i32, &str)] = &[
    (1, "149.154.175.50:443"),
    (1, "[2001:b28:f23d:f001::a]:443"),
    (2, "149.154.167.51:443"),
    (2, "95.161.76.100:443"),
    (2, "[2001:67c:4e8:f002::a]:443"),
    (3, "149.154.175.100:443"),
    (3, "[2001:b28:f23d:f003::a]:443"),
    (4, "149.154.167.91:443"),
    (4, "[2001:67c:4e8:f004::a]:443"),
    (5, "149.154.171.5:443"),
    (5, "[2001:b28:f23f:f005::a]:443"),
];

const TEST: &[(i32, &str)] = &[
    (1, "149.154.175.40:443"),
    (1, "[2001:b28:f23d:f001::e]:443"),
    (2, "149.154.167.40:443"),
    (2, "[2001:67c:4e8:f002::e]:443"),
    (3, "149.154.175.117:443"),
    (3, "[2001:b28:f23d:f003::e]:443"),
];

/// Bootstrap addresses; replace them with `help.getConfig`'s `dc_options` when known.
pub fn default_dcs(test: bool) -> Vec<DcOption> {
    (if test { TEST } else { PROD })
        .iter()
        .map(|(id, a)| DcOption { id: *id, addr: a.parse().unwrap(), media_only: false, secret: None, cdn: false })
        .collect()
}
