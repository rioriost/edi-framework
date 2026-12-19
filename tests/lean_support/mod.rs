use std::process::Command;

pub fn compare(model: &str, cases: Vec<(String, String)>, subject: &str) {
    let lean = std::env::var_os("LEAN_BIN").unwrap_or_else(|| "lean".into());
    let output = Command::new(lean)
        .args(["--run", model])
        .args(cases.iter().map(|(query, _)| query))
        .output()
        .expect("run the pinned Lean oracle");
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let expected = String::from_utf8(output.stdout).expect("UTF-8 Lean oracle output");
    assert_eq!(expected.lines().count(), cases.len());
    for ((query, actual), model) in cases.iter().zip(expected.lines()) {
        assert_eq!(actual, model, "{query}");
    }
    println!("Lean/Rust: {} matched {subject} vectors.", cases.len());
}
