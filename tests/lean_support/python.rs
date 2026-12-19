use std::{env, process::Command};

pub fn compare(script: &str, selector: &str, subject: &str) {
    let python = env::var_os("PYTHON_BIN").unwrap_or_else(|| "python3".into());
    let output = Command::new(python)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-B", script, selector])
        .output()
        .expect("run the offline Lean/Python comparison");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 comparison output");
    assert!(
        output.status.success(),
        "{script} {selector}:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let suffix = format!(" matched {subject} vectors.");
    let mut comparisons = stdout.lines().filter_map(|line| {
        line.strip_prefix("Lean/Python: ")?
            .strip_suffix(&suffix)?
            .parse::<usize>()
            .ok()
            .map(|count| (line, count))
    });
    let (marker, count) = comparisons.next().expect("Python comparison count");
    assert!(count > 0 && comparisons.next().is_none(), "{stdout}");
    println!("{marker}");
}
