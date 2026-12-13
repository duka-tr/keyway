//! Smoke tests of the sync client that need no server (docs/testing.md).
//!
//! The end-to-end tests against the real sync server (sharing, roles, removal, a
//! malicious server) run in the server's repository, which builds against these crates.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use kw_crypto::keys::SecretKey;
use kw_sync::client::Server;
use kw_sync::replica::Replica;
use kw_sync::{Id, Identity, SyncError};

/// A replica keeps unit keys wrapped with the replica key: the same key reads them back,
/// another key reads nothing, and the key bytes never appear in the file.
#[test]
fn smoke_replica_keeps_unit_keys_encrypted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared.kwreplica");
    let replica_key = SecretKey::generate().unwrap();
    let vault = Id::generate().unwrap();
    let unit = Id::generate().unwrap();
    let unit_key = SecretKey::generate().unwrap();

    let replica = Replica::create(
        &path,
        SecretKey::from_bytes(*replica_key.expose()),
        vault,
        "https://sync.example",
    )
    .unwrap();
    replica.put_key(&unit, 3, &unit_key).unwrap();
    drop(replica);

    let reopened = Replica::open(&path, SecretKey::from_bytes(*replica_key.expose())).unwrap();
    assert_eq!(reopened.vault(), vault);
    let keys = reopened.keys().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].0, unit);
    assert_eq!(keys[0].1, 3);
    assert_eq!(keys[0].2.expose(), unit_key.expose());
    drop(reopened);

    let other = Replica::open(&path, SecretKey::generate().unwrap()).unwrap();
    assert!(
        other.keys().is_err(),
        "another replica key must not unwrap unit keys"
    );
    drop(other);

    let mut bytes = Vec::new();
    for suffix in ["", "-wal"] {
        let mut file = path.clone().into_os_string();
        file.push(suffix);
        if let Ok(b) = std::fs::read(&file) {
            bytes.extend(b);
        }
    }
    assert!(
        !bytes
            .windows(unit_key.expose().len())
            .any(|w| w == unit_key.expose()),
        "unit key stored in plaintext"
    );
}

/// A server that cannot be reached is reported as offline (the app keeps working with
/// its local copy), not as a protocol or access error.
#[test]
fn smoke_unreachable_server_is_offline() {
    // Port 9 (discard) on the loopback: nothing listens there, the connection is refused.
    let server = Server::new(
        "http://127.0.0.1:9",
        Identity::generate().unwrap(),
        Identity::generate().unwrap(),
    )
    .unwrap();
    assert_eq!(server.health(), Err(SyncError::Offline));
}
