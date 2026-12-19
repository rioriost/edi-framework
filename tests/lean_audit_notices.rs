use std::{env, process::Command};

#[test]
#[ignore = "requires Python 3.11+ and Lean 4.19.0"]
fn lean_audit_notices_matches_python() {
    let python = env::var_os("PYTHON_BIN").unwrap_or_else(|| "python3".into());
    let output = Command::new(python)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-B",
            "tests/test_lean_audit_notices.py",
            "LeanAuditNoticesComparison.test_offline_notices_match_lean",
        ])
        .output()
        .expect("start the offline P3 audit notice comparison");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 comparison output");
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let matches: Vec<_> = stdout
        .lines()
        .filter_map(|line| {
            let count = line
                .strip_prefix("Lean/Python: ")?
                .strip_suffix(" matched audit notice vectors.")?;
            Some((line, count.parse::<usize>().ok()?))
        })
        .collect();
    assert_eq!(matches.len(), 1, "{stdout}");
    assert!(matches[0].1 > 0);
    println!("{}", matches[0].0);
}
