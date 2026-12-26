use serde_json::{Value, json};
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
fn docker_matrix_cli_preserves_typed_runners_and_multiline_tags() {
    let directory = tempfile::tempdir().unwrap();
    let result = runtime(directory.path(), "docker-workflow-resolve")
        .env("PUSH", "false")
        .env("IMAGE_VERSION", "1.2.3")
        .env("BUILD_DATE", "2026-11-10")
        .env("AUTO_RESOLVE", "false")
        .env("INPUT_MULTI_ARCH", "true")
        .env("INPUT_EXTRA_TAGS", "edge\nstable")
        .env("VARS_RUNNER_X64", r#"["self-hosted","X64"]"#)
        .env("VARS_RUNNER_ARM64", "ubuntu-arm")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "matrix CLI failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let outputs = fs::read_to_string(directory.path().join("outputs")).unwrap();
    let matrix: Value = serde_json::from_str(
        outputs
            .lines()
            .find_map(|line| line.strip_prefix("matrix="))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        matrix["include"][0]["runner"],
        json!(["self-hosted", "X64"])
    );
    assert_eq!(matrix["include"][1]["arch"], "arm64");
    assert!(outputs.contains("extra_tags<<EOF_"));
    assert!(outputs.contains("edge\nstable"));
}

#[test]
fn actual_artifact_preparation_and_trusted_policy_copy_stay_in_the_caller() {
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("keep"), "source\n").unwrap();
    let result = runtime(directory.path(), "pages-prepare-artifact")
        .env("DEPLOY_DIR", ".")
        .env("CLEAN", "true")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert_eq!(
        fs::read_to_string(directory.path().join("keep")).unwrap(),
        "source\n"
    );
    let result = runtime(directory.path(), "pages-prepare-artifact")
        .env("DEPLOY_DIR", "dist")
        .env("CLEAN", "true")
        .output()
        .unwrap();
    assert!(result.status.success());
    assert!(directory.path().join("dist").is_dir());
    let result = runtime(directory.path(), "pages-audit-policy")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "policy copy failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let policy = directory
        .path()
        .join("hub-generator-config/sync-files/config/sitemap-generator-global-config.json");
    let copied: Value = serde_json::from_str(&fs::read_to_string(policy).unwrap()).unwrap();
    assert!(copied.is_object());
    assert_eq!(
        fs::read_to_string(directory.path().join("keep")).unwrap(),
        "source\n"
    );
}

#[test]
fn pages_purge_and_summary_are_derived_from_actual_step_outcomes() {
    let directory = tempfile::tempdir().unwrap();
    let result = runtime(directory.path(), "pages-purge-gate")
        .env("DEPLOY_GATE", "true")
        .env("DEPLOY_OUTCOME", "failure")
        .env("PURGE_REQUESTED", "true")
        .env("ZONE_ID", "a".repeat(32))
        .output()
        .unwrap();
    assert!(result.status.success());
    let output = fs::read_to_string(directory.path().join("outputs")).unwrap();
    assert!(output.contains("purge=false\nreason=deploy-failure"));
    let result = runtime(directory.path(), "pages-summary")
        .env("PROJECT_NAME", "small-site")
        .env("DEPLOYED", "true")
        .env("DEPLOY_OUTCOME", "failure")
        .output()
        .unwrap();
    assert!(result.status.success());
    let report = fs::read_to_string(directory.path().join("summary")).unwrap();
    assert!(report.contains("Deployment intent"));
    assert!(report.contains("failure"));
    assert!(report.contains("Not Assessed"));
}

#[test]
fn actual_digest_export_and_verification_never_clean_on_invalid_digest_input() {
    let directory = tempfile::tempdir().unwrap();
    let digests = directory.path().join("digests-123-1");
    let hash = "a".repeat(64);
    let invoke = |command: &str| {
        let mut process = runtime(directory.path(), command);
        process
            .env("RUNNER_TEMP", directory.path())
            .env("GITHUB_RUN_ID", "123")
            .env("GITHUB_RUN_ATTEMPT", "1")
            .env("DIGESTS_DIR", &digests);
        process
    };
    let result = invoke("docker-workflow-export-digest")
        .env("DIGEST", format!("sha256:{hash}"))
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "digest export failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(digests.join(&hash).is_file());
    let result = invoke("docker-workflow-verify-digests")
        .env("EXPECTED_DIGESTS", "1")
        .output()
        .unwrap();
    assert!(result.status.success());
    let result = invoke("docker-workflow-export-digest")
        .env("DIGEST", "sha256:../outside")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(digests.join(&hash).is_file());
    let result = invoke("docker-workflow-verify-digests")
        .env("EXPECTED_DIGESTS", "2")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(digests.join(&hash).is_file());
}
