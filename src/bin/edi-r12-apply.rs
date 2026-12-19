#[cfg(all(feature = "horizondb", feature = "azure-blob"))]
use edi_local::{BlobRawStore, HorizonDb};
use edi_local::{
    DeploymentProfile, Session, ShardedRawStore, TenancyMode, Tenant,
    capacity_trace::{CapacityRun, CapacityTrace},
};
use std::{env, ffi::OsStr, path::Path, process::ExitCode, time::Duration};

const USAGE: &str = "usage: edi-r12-apply {--local|--local-sharded} {a|b} SOCKET_DIR RAW_ROOT RUN.json DRIVER_ID SECONDS\n\
     or: edi-r12-apply --init-local-sharded NEW_RAW_ROOT\n\
     or: edi-r12-apply --azure-p2 {a|b} WRITER_FQDN DB_CA_PEM DB_UAMI_CLIENT_ID BLOB_ACCOUNT BLOB_UAMI_CLIENT_ID RUN.json DRIVER_ID SECONDS";

type RunError = Box<dyn std::error::Error + Send + Sync>;

fn text(value: &OsStr) -> Result<&str, RunError> {
    value.to_str().ok_or_else(|| USAGE.into())
}

fn require_local(profile: DeploymentProfile, tenancy: TenancyMode) -> Result<(), RunError> {
    if profile != DeploymentProfile::DevelopmentTest {
        return Err("local worker requires the development-test profile".into());
    }
    tenancy.require_shared()?;
    Ok(())
}

fn run() -> Result<Option<u64>, RunError> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let profile = DeploymentProfile::from_env()?;
    let tenancy = TenancyMode::from_env()?;
    if let [mode, root] = args.as_slice()
        && mode == "--init-local-sharded"
    {
        require_local(profile, tenancy)?;
        ShardedRawStore::initialize(Path::new(root))?;
        return Ok(None);
    }
    let [mode, tenant, rest @ .., manifest, driver_id, seconds] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let tenant = match text(tenant)? {
        "a" => Tenant::A,
        "b" => Tenant::B,
        _ => return Err("tenant must be a or b".into()),
    };
    let seconds = text(seconds)?.parse::<u64>()?;
    if !(1..=3_900).contains(&seconds) {
        return Err("R12 worker duration must be 1 to 3,900 seconds".into());
    }
    let budget = Duration::from_secs(seconds);
    let driver_id = text(driver_id)?;
    let inputs = || -> Result<(CapacityTrace, CapacityRun), RunError> {
        let plan = CapacityRun::read_pinned(Path::new(manifest))?;
        let trace = CapacityTrace::from_worker_env(&plan, tenant, driver_id)?;
        Ok((trace, plan))
    };
    let applied = match (text(mode)?, rest) {
        (mode @ ("--local" | "--local-sharded"), [socket, raw]) => {
            require_local(profile, tenancy)?;
            let raw = Path::new(raw);
            let sharded = if mode == "--local-sharded" {
                Some(ShardedRawStore::open(raw)?)
            } else {
                ShardedRawStore::require_flat_root(raw)?;
                None
            };
            let (trace, plan) = inputs()?;
            let mut session = Session::connect(Path::new(socket), tenant)?;
            match &sharded {
                Some(store) => {
                    session.drain_capacity_driver(store, &trace, &plan, driver_id, budget)?
                }
                None => session.drain_capacity_driver(raw, &trace, &plan, driver_id, budget)?,
            }
        }
        #[cfg(all(feature = "horizondb", feature = "azure-blob"))]
        ("--azure-p2", [writer, ca, db_id, account, raw_reader_id]) => {
            profile.require_production_like()?;
            let (trace, plan) = inputs()?;
            let db = HorizonDb::new_for_mode(
                tenancy,
                tenant,
                text(writer)?,
                text(db_id)?,
                Path::new(ca),
            )?;
            let store = BlobRawStore::new(tenant, text(account)?, text(raw_reader_id)?)?;
            db.connect()?
                .drain_capacity_driver(&store, &trace, &plan, driver_id, budget)?
        }
        #[cfg(not(all(feature = "horizondb", feature = "azure-blob")))]
        ("--azure-p2", _) => {
            return Err("--azure-p2 requires the horizondb and azure-blob features".into());
        }
        _ => return Err(USAGE.into()),
    };
    Ok(Some(applied))
}

#[tokio::main]
async fn main() -> ExitCode {
    match tokio::task::spawn_blocking(run).await {
        Ok(Ok(Some(applied))) => {
            println!("applied={applied}");
            ExitCode::SUCCESS
        }
        Ok(Ok(None)) => ExitCode::SUCCESS,
        Ok(Err(error)) => {
            eprintln!("edi-r12-apply: {error}");
            ExitCode::FAILURE
        }
        Err(_) => {
            eprintln!("edi-r12-apply: worker task failed");
            ExitCode::FAILURE
        }
    }
}
