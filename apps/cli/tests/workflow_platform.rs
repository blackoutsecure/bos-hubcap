use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn runtime(directory: &Path, command: &str) -> Command {
    let mut process = Command::new(env!("CARGO_BIN_EXE_bos-automation"));
    process
        .arg(command)
        .current_dir(directory)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").expect("test PATH"))
        .env("HOME", directory)
        .env("GITHUB_WORKSPACE", directory)
        .env("GITHUB_OUTPUT", directory.join("outputs"))
        .env("GITHUB_STEP_SUMMARY", directory.join("summary"));
    process
}

#[test]
fn actual_fleet_cli_publishes_the_validated_matrix_and_denies_ambiguous_names() {
    let directory = tempfile::tempdir().unwrap();
    let mut command = runtime(directory.path(), "fleet-workflow-plan");
    command
        .env("BLOCK_NAME", "receiver")
        .env("BLOCK_VERSION", "1.2.3")
        .env("BLOCK_TYPE", "sw.application")
        .env("BALENA_YML_PATH", "./balena.yml")
        .env("BALENA_API_TOKEN", "offline-fixture-token")
        .env(
            "TARGETS",
            r#"[{"name":"edge","fleet":"company/receivers","default_device_type":"raspberrypi4-64","supported_device_types":"raspberrypi4-64,generic-aarch64"}]"#,
        );
    let result = command.output().unwrap();
    assert!(
        result.status.success(),
        "fleet CLI failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let outputs = fs::read_to_string(directory.path().join("outputs")).unwrap();
    let matrix: Value = serde_json::from_str(
        outputs
            .lines()
            .find_map(|line| line.strip_prefix("matrix="))
            .expect("validated matrix output"),
    )
    .unwrap();
    assert_eq!(matrix["include"][0]["name"], "edge");
    assert!(outputs.lines().any(|line| line == r#"selected=["edge"]"#));
    fs::remove_file(directory.path().join("outputs")).unwrap();
    let result = command.env("TARGET_FILTER", "not-known").output().unwrap();
    assert!(!result.status.success());
    assert!(!directory.path().join("outputs").exists());
}

#[test]
fn actual_template_cli_frames_untrusted_multiline_values_without_command_output() {
    let directory = tempfile::tempdir().unwrap();
    let value = "first\nEOF_attempt\n::error::not-a-workflow-command\n";
    let result = runtime(directory.path(), "fleet-workflow-templates")
        .env("TARGET_NAME", "edge")
        .env("TARGET_FLEET", "company/receivers")
        .env("DEFAULT_DEVICE_TYPE", "raspberrypi4-64")
        .env("SUPPORTED_DEVICE_TYPES", "raspberrypi4-64")
        .env("TARGET_DESCRIPTION", value)
        .output()
        .unwrap();
    assert!(result.status.success());
    assert!(!String::from_utf8_lossy(&result.stdout).contains("::error::"));
    let outputs = fs::read_to_string(directory.path().join("outputs")).unwrap();
    let delimiter = outputs
        .lines()
        .next()
        .unwrap()
        .strip_prefix("description<<")
        .unwrap();
    assert!(!value.contains(delimiter));
    assert!(outputs.contains(value));
    assert!(outputs.contains(&format!("\n{delimiter}\n")));
}

#[test]
fn openwrt_denial_reports_not_assessed_before_any_provider_or_fork_operation() {
    let directory = tempfile::tempdir().unwrap();
    let result = runtime(directory.path(), "openwrt-bump")
        .env("FORK_OWNER", "bot-fork")
        .env("GITHUB_REPOSITORY", "blackoutsecure/bos-automation-hub")
        .output()
        .unwrap();
    assert!(!result.status.success());
    let report = fs::read_to_string(directory.path().join("summary")).unwrap();
    assert!(report.contains("Not Assessed"));
    assert!(!report.contains("| Changed? | `false`"));
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
}
