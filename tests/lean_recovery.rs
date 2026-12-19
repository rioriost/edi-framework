use std::{env, process::Command};

#[test]
#[ignore = "requires Python 3.11+ and Lean 4.19.0"]
fn lean_recovery_evidence_matches_python() {
    compare(
        "LeanRecoveryComparison.test_offline_recovery_verifiers_match_lean",
        " matched recovery evidence vectors.",
    );
}

#[test]
#[ignore = "requires Python 3.11+ and Lean 4.19.0"]
fn lean_sql_suppression_projection_matches_python() {
    compare(
        "LeanRecoveryComparison.test_sql_suppression_projection_matches_lean",
        " matched SQL suppression projection vectors.",
    );
}

fn compare(selector: &str, suffix: &str) {
    let python = env::var_os("PYTHON_BIN").unwrap_or_else(|| "python3".into());
    let output = Command::new(python)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-B", "tests/test_lean_recovery.py", selector])
        .output()
        .expect("start the offline P3 Python comparisons");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 comparison output");
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut comparisons = stdout.lines().filter(|line| {
        line.strip_prefix("Lean/Python: ")
            .and_then(|rest| rest.strip_suffix(suffix))
            .and_then(|count| count.parse::<usize>().ok())
            .is_some_and(|count| count > 0)
    });
    let marker = comparisons.next().expect("Python comparison count");
    assert!(comparisons.next().is_none(), "{stdout}");
    println!("{marker}");
}
