use crate::{
    Error, Tenant,
    capacity_trace::{LocalRawLoadTimeline, LocalRawTimeline},
    domain::MAX_ENVELOPE_BYTES,
};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tempfile::NamedTempFile;

/// Content-addressed raw storage. `store` must durably create or verify the exact bytes
/// without overwriting an existing object. Implementations must isolate tenant namespaces.
pub trait RawStore {
    fn store(&self, tenant: Tenant, hash: &str, bytes: &[u8]) -> Result<(), Error>;
    fn load(&self, tenant: Tenant, hash: &str) -> Result<Vec<u8>, Error>;

    #[doc(hidden)]
    fn store_for_capacity(
        &self,
        tenant: Tenant,
        hash: &str,
        bytes: &[u8],
    ) -> Result<Option<LocalRawTimeline>, Error> {
        self.store(tenant, hash, bytes)?;
        Ok(None)
    }

    #[doc(hidden)]
    fn load_for_capacity(
        &self,
        tenant: Tenant,
        hash: &str,
    ) -> Result<(Vec<u8>, Option<LocalRawLoadTimeline>), Error> {
        self.load(tenant, hash).map(|bytes| (bytes, None))
    }
}

pub(crate) fn digest(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}

pub(crate) fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

const SHARDED_LAYOUT: &str = ".edi-r12-sharded-v1";
const SHARDS: [&str; 16] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f",
];

/// Local R12 layout for a dedicated, newly initialized raw root.
pub struct ShardedRawStore(PathBuf);

impl ShardedRawStore {
    /// Creates a new root. Existing roots are never adopted or migrated.
    pub fn initialize(root: &Path) -> io::Result<()> {
        let parent = Self::private_parent(root)?;
        let name = root.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "missing sharded raw root name")
        })?;
        let root = parent.join(name);
        create_private_directory(&root)?;
        let layout = root.join(SHARDED_LAYOUT);
        create_private_directory(&layout)?;
        for tenant in [Tenant::A, Tenant::B] {
            let directory = root.join(tenant.role());
            create_private_directory(&directory)?;
            for prefix in SHARDS {
                let shard = directory.join(prefix);
                create_private_directory(&shard)?;
                File::open(shard)?.sync_all()?;
            }
            File::open(directory)?.sync_all()?;
        }
        File::open(&root)?.sync_all()?;
        File::open(parent)?.sync_all()?;
        // Publish readiness after the root and its buckets are durable.
        create_private_directory(&layout.join("ready"))?;
        File::open(layout)?.sync_all()
    }

    pub fn open(root: &Path) -> io::Result<Self> {
        check_private_directory(root)?;
        let root = root.canonicalize()?;
        Self::private_parent(&root)?;
        let layout = root.join(SHARDED_LAYOUT);
        check_private_directory(&layout)?;
        check_private_directory(&layout.join("ready"))?;
        File::open(layout)?.sync_all()?;
        for tenant in [Tenant::A, Tenant::B] {
            let directory = root.join(tenant.role());
            check_private_directory(&directory)?;
            for entry in fs::read_dir(&directory)? {
                let name = entry?.file_name();
                if !SHARDS.iter().any(|prefix| name == *prefix) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected entry in sharded raw tenant directory",
                    ));
                }
            }
            for prefix in SHARDS {
                check_private_directory(&directory.join(prefix))?;
            }
        }
        Ok(Self(root))
    }

    fn private_parent(path: &Path) -> io::Result<PathBuf> {
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing sharded raw root parent",
            )
        })?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        }
        .canonicalize()?;
        check_private_directory(&parent)?;
        Ok(parent)
    }

    pub fn require_flat_root(root: &Path) -> io::Result<()> {
        match root.join(SHARDED_LAYOUT).symlink_metadata() {
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sharded raw root cannot be used in flat mode",
            )),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

fn create_private_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "sharded raw storage requires Unix",
        ))
    }
}

fn check_private_directory(path: &Path) -> io::Result<()> {
    let metadata = path.symlink_metadata()?;
    #[cfg(unix)]
    let private = {
        use std::os::unix::fs::PermissionsExt as _;
        metadata.permissions().mode() & 0o077 == 0
    };
    #[cfg(not(unix))]
    let private = false;
    if metadata.is_dir() && private {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sharded raw layout requires owner-only directories",
        ))
    }
}

#[derive(Clone, Copy)]
enum Layout {
    Flat,
    Sharded,
}

impl Layout {
    fn directory(self, root: &Path, tenant: Tenant, hash: &str) -> PathBuf {
        let directory = root.join(tenant.role());
        match self {
            Self::Flat => directory,
            Self::Sharded => directory.join(&hash[..1]),
        }
    }
}

impl RawStore for Path {
    fn store(&self, tenant: Tenant, hash: &str, bytes: &[u8]) -> Result<(), Error> {
        store_local(self, Layout::Flat, tenant, hash, bytes, || ()).map(|_| ())
    }

    fn store_for_capacity(
        &self,
        tenant: Tenant,
        hash: &str,
        bytes: &[u8],
    ) -> Result<Option<LocalRawTimeline>, Error> {
        store_local(self, Layout::Flat, tenant, hash, bytes, Instant::now).map(Some)
    }

    fn load(&self, tenant: Tenant, hash: &str) -> Result<Vec<u8>, Error> {
        load_local(self, Layout::Flat, tenant, hash, || ()).map(|(bytes, _)| bytes)
    }

    fn load_for_capacity(
        &self,
        tenant: Tenant,
        hash: &str,
    ) -> Result<(Vec<u8>, Option<LocalRawLoadTimeline>), Error> {
        load_local(self, Layout::Flat, tenant, hash, Instant::now)
            .map(|(bytes, timing)| (bytes, Some(timing)))
    }
}

impl RawStore for ShardedRawStore {
    fn store(&self, tenant: Tenant, hash: &str, bytes: &[u8]) -> Result<(), Error> {
        store_local(&self.0, Layout::Sharded, tenant, hash, bytes, || ()).map(|_| ())
    }

    fn store_for_capacity(
        &self,
        tenant: Tenant,
        hash: &str,
        bytes: &[u8],
    ) -> Result<Option<LocalRawTimeline>, Error> {
        store_local(&self.0, Layout::Sharded, tenant, hash, bytes, Instant::now).map(Some)
    }

    fn load(&self, tenant: Tenant, hash: &str) -> Result<Vec<u8>, Error> {
        load_local(&self.0, Layout::Sharded, tenant, hash, || ()).map(|(bytes, _)| bytes)
    }

    fn load_for_capacity(
        &self,
        tenant: Tenant,
        hash: &str,
    ) -> Result<(Vec<u8>, Option<LocalRawLoadTimeline>), Error> {
        load_local(&self.0, Layout::Sharded, tenant, hash, Instant::now)
            .map(|(bytes, timing)| (bytes, Some(timing)))
    }
}

fn load_local<T>(
    root: &Path,
    layout: Layout,
    tenant: Tenant,
    hash: &str,
    stamp: impl Fn() -> T,
) -> Result<(Vec<u8>, LocalRawLoadTimeline<T>), Error> {
    if !valid_hash(hash) {
        return Err(Error::InvalidInput);
    }
    let mut raw = Vec::new();
    let file = File::open(layout.directory(root, tenant, hash).join(hash))?;
    let opened = stamp();
    file.take((MAX_ENVELOPE_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    let read = stamp();
    if raw.len() > MAX_ENVELOPE_BYTES || digest(&raw) != hash {
        return Err(Error::RawMismatch);
    }
    Ok((raw, LocalRawLoadTimeline { opened, read }))
}

fn store_local<T>(
    root: &Path,
    layout: Layout,
    tenant: Tenant,
    hash: &str,
    bytes: &[u8],
    stamp: impl Fn() -> T,
) -> Result<LocalRawTimeline<T>, Error> {
    if bytes.len() > MAX_ENVELOPE_BYTES || digest(bytes) != hash {
        return Err(Error::RawMismatch);
    }
    let directory = layout.directory(root, tenant, hash);
    if matches!(layout, Layout::Flat) {
        fs::create_dir_all(&directory)?;
    }
    let mut temporary = NamedTempFile::new_in(&directory)?;
    temporary.write_all(bytes)?;
    let file_sync_start = stamp();
    temporary.as_file().sync_all()?;
    let publish_start = stamp();
    let path = directory.join(hash);
    match publish_local(temporary, &path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            if load_local(root, layout, tenant, hash, || ())?.0 != bytes {
                return Err(Error::RawMismatch);
            }
        }
        Err(error) => return Err(error.into()),
    }
    let tenant_sync_start = stamp();
    File::open(directory)?.sync_all()?;
    let root_sync_start = if matches!(layout, Layout::Flat) {
        let started = stamp();
        File::open(root)?.sync_all()?;
        Some(started)
    } else {
        // Initialization synced the sharded hierarchy; publication only changes the bucket.
        None
    };
    Ok(LocalRawTimeline {
        file_sync_start,
        publish_start,
        tenant_sync_start,
        root_sync_start,
    })
}

fn publish_local(temporary: NamedTempFile, path: &Path) -> io::Result<()> {
    // APFS exclusive rename can stall under concurrent publication.
    #[cfg(target_os = "macos")]
    match fs::hard_link(temporary.path(), path) {
        Ok(()) => return temporary.close(),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ENOTSUP | libc::EOPNOTSUPP | libc::ENOSYS)
            ) => {}
        Err(error) => return Err(error),
    }
    temporary
        .persist_noclobber(path)
        .map(drop)
        .map_err(|error| error.error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Barrier, thread};

    #[cfg(unix)]
    fn private_tempdir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt as _;

        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn sharded_raw_roots_cannot_adopt_or_mix_flat_storage() {
        let parent = private_tempdir();
        let flat = parent.path().join("flat");
        let bytes = b"original";
        let hash = digest(bytes);
        let flat_timing = flat
            .as_path()
            .store_for_capacity(Tenant::A, &hash, bytes)
            .unwrap()
            .unwrap();
        assert!(flat_timing.root_sync_start.is_some());
        assert!(ShardedRawStore::initialize(&flat).is_err());
        assert!(ShardedRawStore::open(&flat).is_err());
        assert!(ShardedRawStore::require_flat_root(&flat).is_ok());
        assert_eq!(flat.as_path().load(Tenant::A, &hash).unwrap(), bytes);

        let sharded = parent.path().join("sharded");
        ShardedRawStore::initialize(&sharded).unwrap();
        assert!(ShardedRawStore::require_flat_root(&sharded).is_err());
        assert!(ShardedRawStore::initialize(&sharded).is_err());
        let store = ShardedRawStore::open(&sharded).unwrap();
        let sharded_timing = store
            .store_for_capacity(Tenant::A, &hash, bytes)
            .unwrap()
            .unwrap();
        assert!(sharded_timing.root_sync_start.is_none());
        store.store(Tenant::A, &hash, bytes).unwrap();
        assert!(store.load(Tenant::B, &hash).is_err());
        let path = sharded.join(Tenant::A.role()).join(&hash[..1]).join(&hash);
        assert_eq!(fs::read(&path).unwrap(), bytes);
        let reopened = ShardedRawStore::open(&sharded).unwrap();
        assert_eq!(reopened.load(Tenant::A, &hash).unwrap(), bytes);
        fs::write(&path, b"tampered").unwrap();
        assert!(matches!(
            reopened.store(Tenant::A, &hash, bytes),
            Err(Error::RawMismatch)
        ));
        assert_eq!(fs::read(&path).unwrap(), b"tampered");
        fs::write(sharded.join(Tenant::B.role()).join(&hash), bytes).unwrap();
        assert!(ShardedRawStore::open(&sharded).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn incomplete_or_redirected_sharded_layout_is_rejected() {
        use std::os::unix::fs::PermissionsExt as _;

        let parent = private_tempdir();
        let shared = parent.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
        let untrusted = shared.join("sharded");
        assert!(ShardedRawStore::initialize(&untrusted).is_err());
        assert!(!untrusted.exists());

        let root = parent.path().join("sharded");
        ShardedRawStore::initialize(&root).unwrap();
        let layout = root.join(SHARDED_LAYOUT);
        let ready = layout.join("ready");
        fs::remove_dir(&ready).unwrap();
        assert!(ShardedRawStore::open(&root).is_err());
        assert!(ShardedRawStore::require_flat_root(&root).is_err());
        create_private_directory(&ready).unwrap();
        let shard = root.join(Tenant::A.role()).join("0");
        fs::remove_dir(&shard).unwrap();
        std::os::unix::fs::symlink(root.join(Tenant::B.role()).join("0"), &shard).unwrap();
        assert!(ShardedRawStore::open(&root).is_err());
    }

    #[test]
    fn concurrent_publication_preserves_the_winner_and_cleans_temporary_names() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("original");
        let ready = Barrier::new(2);
        thread::scope(|scope| {
            let workers = [b"first".as_slice(), b"second".as_slice()].map(|bytes| {
                let mut staged = NamedTempFile::new_in(directory.path()).unwrap();
                staged.write_all(bytes).unwrap();
                staged.as_file().sync_all().unwrap();
                let (ready, target) = (&ready, &target);
                scope.spawn(move || {
                    ready.wait();
                    (bytes, publish_local(staged, target))
                })
            });
            match workers.map(|worker| worker.join().unwrap()) {
                [(winner, Ok(())), (_, Err(error))] | [(_, Err(error)), (winner, Ok(()))] => {
                    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
                    assert_eq!(fs::read(&target).unwrap(), winner);
                }
                results => panic!("expected a single publisher, got {results:?}"),
            }
        });
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }
}
