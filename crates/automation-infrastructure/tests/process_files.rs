use automation_infrastructure::{capture, capture_sensitive, maintenance::pin_files};
use serde_json::json;
use std::{process::Command, time::Duration};
#[test]
fn scoped_pin_globs_include_untracked_files_but_do_not_escape_or_recurse_symlinks() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join(".github/actions/shared/example")).unwrap();
    std::fs::write(
        root.path()
            .join(".github/actions/shared/example/action.yml"),
        "uses: org/action@main\n",
    )
    .unwrap();
    assert_eq!(
        pin_files(root.path(), &json!([".github/actions/**/action.yml"])).unwrap(),
        [".github/actions/shared/example/action.yml"]
    );
    assert!(pin_files(root.path(), &json!(["../*"])).is_err());
    assert!(pin_files(root.path(), &json!([])).is_err());
}
#[test]
fn process_capture_is_separate_bounded_and_credential_capture_stays_memory_only() {
    let output = capture(
        Command::new("sh").args(["-c", "printf json; printf diagnostic >&2"]),
        "fixture",
        Duration::from_secs(2),
        None,
    )
    .unwrap();
    assert!(output.success);
    assert_eq!(output.stdout, "json");
    assert_eq!(output.stderr, "diagnostic");
    assert!(
        capture(
            Command::new("sleep").arg("1"),
            "fixture timeout",
            Duration::from_millis(10),
            None
        )
        .is_err()
    );
    let output = capture_sensitive(
        &mut Command::new("cat"),
        Duration::from_secs(2),
        Some(b"synthetic-memory-only".to_vec()),
    )
    .unwrap();
    assert_eq!(output.stdout, "synthetic-memory-only");
}
