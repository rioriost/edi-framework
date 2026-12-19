use edi_local::{DeploymentProfile, TenancyMode, Tenant};
use std::{env, process::Command};

mod lean_support;

const PROBE: &str = "EDI_LEAN_CONFIG_PROBE";

fn observation() -> String {
    let p = DeploymentProfile::from_env().map_or_else(
        |_| "invalid".into(),
        |profile| {
            format!(
                "{},{}",
                profile.id(),
                profile.require_production_like().is_ok()
            )
        },
    );
    let t = TenancyMode::from_env().map_or_else(
        |_| "invalid".into(),
        |mode| {
            format!(
                "{},{},{}",
                mode.require_shared().is_ok(),
                mode.database(Tenant::A),
                mode.database(Tenant::B)
            )
        },
    );
    format!("{p};{t}")
}

#[test]
#[ignore = "requires the pinned Lean executable"]
fn lean_configuration_matches_rust() {
    if env::var_os(PROBE).is_some() {
        println!("\nConfig: {}", observation());
        return;
    }
    let cases = [
        None,
        Some("development-test"),
        Some("production-like"),
        Some(""),
        Some("PRODUCTION-LIKE"),
        Some(" production-like"),
        Some("development-test "),
    ];
    let modes = [
        None,
        Some("shared_rls"),
        Some("database_per_tenant"),
        Some(""),
        Some("SHARED_RLS"),
        Some(" database_per_tenant"),
        Some("shared_rls "),
    ];
    let binary = env::current_exe().expect("integration-test executable");
    let mut comparisons = Vec::new();
    for profile in cases {
        for tenancy in modes {
            let mut child = Command::new(&binary);
            child.args([
                "--exact",
                "lean_configuration_matches_rust",
                "--ignored",
                "--nocapture",
            ]);
            child.env(PROBE, "1");
            for (name, value) in [
                ("EDI_DEPLOYMENT_PROFILE", profile),
                ("EDI_TENANCY_MODE", tenancy),
            ] {
                if let Some(value) = value {
                    child.env(name, value);
                } else {
                    child.env_remove(name);
                }
            }
            let output = child.output().expect("run isolated configuration probe");
            assert!(output.status.success(), "{:?}", output.status);
            let cases = String::from_utf8(output.stdout).expect("UTF-8 configuration probe");
            let actual = cases
                .lines()
                .find_map(|line| line.strip_prefix("Config: "))
                .unwrap();
            comparisons.push((
                format!(
                    "{}|{}",
                    profile.unwrap_or("<unset>"),
                    tenancy.unwrap_or("<unset>")
                ),
                actual.to_owned(),
            ));
        }
    }
    lean_support::compare("spec/lean/LocalConfig.lean", comparisons, "configuration");
}
