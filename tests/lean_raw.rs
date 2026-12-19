use edi_local::{Error, RawStore, ShardedRawStore, Tenant};
use sha2::{Digest as _, Sha256};
use std::{fs, io, os::unix::fs::PermissionsExt as _, path::Path};

mod lean_support;

fn stored_file(root: &Path, hash: &str) -> String {
    fn find(root: &Path, dir: &Path, hash: &str, matches: &mut Vec<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                find(root, &path, hash, matches);
            } else if path.file_name().unwrap() == hash {
                matches.push(
                    path.strip_prefix(root)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned(),
                );
            }
        }
    }
    let mut matches = Vec::new();
    find(root, root, hash, &mut matches);
    assert_eq!(matches.len(), 1, "{matches:?}");
    matches.remove(0)
}

#[test]
#[ignore = "requires the pinned Lean executable"]
fn lean_raw_placement_matches_rust() {
    let temp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let sharded = temp.path().join("sharded");
    ShardedRawStore::initialize(&sharded).unwrap();
    let shards = ShardedRawStore::open(&sharded).unwrap();
    let flat = temp.path().join("flat");
    fs::create_dir(&flat).unwrap();
    let mut cases = Vec::new();
    for (store, root, layout) in [
        (None, flat.as_path(), "flat"),
        (Some(&shards), sharded.as_path(), "sharded"),
    ] {
        let load = |tenant, hash: &str| match store {
            Some(shards) => shards.load(tenant, hash),
            None => root.load(tenant, hash),
        };
        let put = |tenant, hash: &str, bytes: &[u8]| match store {
            Some(shards) => shards.store(tenant, hash, bytes),
            None => root.store(tenant, hash, bytes),
        };
        for hash in [
            "".into(),
            "1".into(),
            "0".repeat(63),
            "0".repeat(64),
            "f".repeat(64),
            "a".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
            "-".repeat(64),
            "\u{ff10}".repeat(64),
        ] {
            let actual = match load(Tenant::A, &hash) {
                Err(Error::InvalidInput) => "invalid",
                Err(Error::Storage(err)) if err.kind() == io::ErrorKind::NotFound => "missing",
                other => panic!("unexpected raw load: {other:?}"),
            };
            cases.push((format!("load|{hash}"), actual.into()));
        }
        for (tenant, other, label) in [(Tenant::A, Tenant::B, "a"), (Tenant::B, Tenant::A, "b")] {
            for size in [0, 1, 20479, 20480, 20481] {
                let raw = vec![label.as_bytes()[0]; size];
                let computed = format!("{:x}", Sha256::digest(&raw));
                for hash in [&computed, &"0".repeat(64), &String::new()] {
                    let actual = match put(tenant, hash, &raw) {
                        Ok(()) => {
                            assert_eq!(load(tenant, hash).unwrap(), raw);
                            if size != 0 {
                                assert!(
                                    matches!(load(other, hash), Err(Error::Storage(e)) if e.kind() == io::ErrorKind::NotFound)
                                );
                                stored_file(root, hash)
                            } else {
                                let path = stored_file(root, hash);
                                fs::remove_file(root.join(&path)).unwrap();
                                path
                            }
                        }
                        Err(Error::RawMismatch) => "mismatch".into(),
                        Err(error) => panic!("unexpected raw store: {error}"),
                    };
                    cases.push((
                        format!("store|{label}|{layout}|{size}|{hash}|{computed}"),
                        actual,
                    ));
                }
            }
        }
    }
    lean_support::compare("spec/lean/LocalRaw.lean", cases, "raw placement");
}
