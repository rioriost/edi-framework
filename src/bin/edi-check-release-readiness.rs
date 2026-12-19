use edi_local::p6_readiness::{
    RequirementEvidence, ReviewRequirementId, RolloutPlan, StakeholderApproval, TraceabilityMatrix,
    VerificationStatus,
};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env,
    error::Error,
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
};

const MAX_INPUT_BYTES: u64 = 64 * 1024;
const USAGE: &str = "\
Usage:
  edi-check-release-readiness --manifest-sha256 PLAN.json EVIDENCE.json ARTIFACT_DIR
  edi-check-release-readiness --check PLAN.json EVIDENCE.json APPROVALS.json ARTIFACT_DIR TARGET_SHA256 MANIFEST_SHA256";

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, Box<dyn Error>> {
    let contextualize = |error: io::Error| format!("{}: {error}", path.display());
    if !fs::metadata(path).map_err(contextualize)?.is_file() {
        return Err(format!("{}: expected a regular JSON file", path.display()).into());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_INPUT_BYTES + 1).read_to_end(&mut bytes))
        .map_err(contextualize)?;
    if bytes.len() as u64 > MAX_INPUT_BYTES {
        return Err(format!("{}: input exceeds the 64 KiB limit", path.display()).into());
    }
    serde_json::from_slice(&bytes).map_err(|error| format!("{}: {error}", path.display()).into())
}

fn read_release_inputs(
    plan_path: &Path,
    evidence_path: &Path,
) -> Result<(RolloutPlan, TraceabilityMatrix), Box<dyn Error>> {
    let plan: RolloutPlan = read_json(plan_path)?;
    plan.validate()?;
    let mut matrix = TraceabilityMatrix::new();
    for entry in read_json::<Vec<RequirementEvidence>>(evidence_path)? {
        if matrix.get(entry.requirement).is_some() {
            return Err(
                format!("duplicate evidence record for {}", entry.requirement.code()).into(),
            );
        }
        matrix.record_evidence(entry);
    }
    Ok((plan, matrix))
}

fn verify_artifacts(matrix: &TraceabilityMatrix, directory: &Path) -> Result<(), Box<dyn Error>> {
    if !directory
        .symlink_metadata()
        .map_err(|error| format!("artifact directory {}: {error}", directory.display()))?
        .is_dir()
    {
        return Err(format!(
            "{}: expected an artifact directory, not a symlink",
            directory.display()
        )
        .into());
    }
    let mut checked = BTreeSet::new();
    for id in ReviewRequirementId::ALL {
        let Some(entry) = matrix.get(id) else {
            continue;
        };
        if entry.status != VerificationStatus::Verified {
            continue;
        }
        if !entry.has_valid_digest() {
            return Err(format!("{}: invalid verified evidence URI or SHA-256", id.code()).into());
        }
        if !checked.insert(entry.artifact_sha256.as_str()) {
            continue;
        }
        let path = directory.join(&entry.artifact_sha256);
        let contextualize =
            |error: io::Error| format!("{} artifact {}: {error}", id.code(), path.display());
        if !path.symlink_metadata().map_err(contextualize)?.is_file() {
            return Err(format!(
                "{} artifact {}: expected a regular file",
                id.code(),
                path.display()
            )
            .into());
        }
        let mut file = File::open(&path).map_err(contextualize)?;
        let mut hash = Sha256::new();
        io::copy(&mut file, &mut hash).map_err(contextualize)?;
        if format!("{:x}", hash.finalize()) != entry.artifact_sha256 {
            return Err(format!(
                "{} artifact {}: SHA-256 mismatch",
                id.code(),
                path.display()
            )
            .into());
        }
    }
    Ok(())
}

fn run(args: &[OsString]) -> Result<(), Box<dyn Error>> {
    match args {
        [mode, plan, evidence, artifacts] if mode == "--manifest-sha256" => {
            let (plan, matrix) = read_release_inputs(Path::new(plan), Path::new(evidence))?;
            verify_artifacts(&matrix, Path::new(artifacts))?;
            writeln!(io::stdout().lock(), "{}", matrix.manifest_sha256(&plan))?;
        }
        [
            mode,
            plan,
            evidence,
            approvals,
            artifacts,
            target_pin,
            manifest_pin,
        ] if mode == "--check" => {
            let (plan, matrix) = read_release_inputs(Path::new(plan), Path::new(evidence))?;
            if target_pin.to_str() != Some(&plan.target_sha256) {
                return Err("plan target does not match the trusted target SHA-256".into());
            }
            let approvals: Vec<StakeholderApproval> = read_json(Path::new(approvals))?;
            let report = matrix.evaluate_release_readiness(&plan, &approvals);
            if manifest_pin.to_str() != Some(report.manifest_sha256()) {
                return Err("manifest does not match the approved SHA-256".into());
            }
            if !report.is_ready() {
                return Err(format!("{:?}", report.block_reasons()).into());
            }
            verify_artifacts(&matrix, Path::new(artifacts))?;
            let mut stdout = io::stdout().lock();
            serde_json::to_writer(&mut stdout, &report)?;
            writeln!(stdout)?;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("P6 release evidence rejected: {error}");
            ExitCode::FAILURE
        }
    }
}
