use automation_application::{HttpResponse, JsonHttp, Result, workflow_runtime as policy};
use serde_json::{Value, json};
use std::{cell::RefCell, collections::VecDeque};
struct Fake(RefCell<VecDeque<(&'static str, &'static str, u16, Value)>>);
impl Fake {
    fn new(rows: Vec<(&'static str, &'static str, u16, Value)>) -> Self {
        Self(RefCell::new(rows.into()))
    }
    fn done(&self) {
        assert!(self.0.borrow().is_empty());
    }
}
impl JsonHttp for Fake {
    fn request(&self, m: &str, p: &str, payload: Option<&Value>) -> Result<HttpResponse> {
        let (method, path, status, body) = self
            .0
            .borrow_mut()
            .pop_front()
            .expect("Unexpected provider operation");
        assert_eq!((m, p), (method, path));
        if m == "POST" {
            let s = payload.unwrap().to_string();
            assert!(!s.contains("ghp_abcdefghijklmnopqrstuvwxyz0000000000"));
            assert_eq!(payload.unwrap()["temperature"], 0.1);
        }
        Ok(HttpResponse { status, body })
    }
}
#[test]
fn security_config_mode_input_and_signal_precedence_match_source() {
    let files = vec![
        "src/one.TS".into(),
        "pyproject.toml".into(),
        "tools/run.sh".into(),
        "node_modules/ignored.py".into(),
    ];
    let input = json!({"EVENT_NAME":"workflow_call","CONFIG_AUTHORITATIVE":"false","INPUT_ENABLE_NODE_LINT":"false","INPUT_ENABLE_PYTHON_LINT":"","INPUT_ENABLE_SHELL_LINT":"false"});
    let gate =
        policy::security_settings(&json!({"gate":{"node_lint_mode":"auto"}}), &input, &files)
            .unwrap();
    assert_eq!(gate["enable_node_lint"], true);
    assert_eq!(gate["enable_python_lint"], true);
    assert_eq!(gate["enable_shell_lint"], false);
    assert_eq!(
        gate["quality_applicability"]["node"]["signals"],
        json!([".ts"])
    );
    assert!(
        policy::security_settings(
            &json!({"gate":{"node_lint_mode":"unknown"}}),
            &input,
            &files
        )
        .is_err()
    );
    assert!(policy::security_settings(&json!({"gate":null}), &input, &files).is_err());
    let absent = policy::security_settings(&json!({}), &json!({"EVENT_NAME":"push"}), &[]).unwrap();
    assert_eq!(
        absent["quality_applicability"]["node"]["status"],
        "not_applicable"
    );
}
#[test]
fn security_report_unknown_skip_disabled_and_context_do_not_turn_green() {
    let input = json!({"R_CONFIG":"failure","R_LINT":"alien","R_NODE":"skipped","R_PYTHON":"success","A_PYTHON":"false","R_SHELL":"skipped"});
    let gate = json!({"quality_applicability":{"node":{"status":"disabled","reason":"Disabled by policy."}}});
    let result = policy::security_findings(&input, &json!({}), &gate, &json!({})).unwrap();
    let findings = result["findings"].as_array().unwrap();
    assert_eq!(
        findings.iter().find(|f| f["id"] == "SG001").unwrap()["severity"],
        "fail"
    );
    assert_eq!(
        findings.iter().find(|f| f["id"] == "SG010").unwrap()["severity"],
        "fail"
    );
    assert_eq!(
        findings.iter().find(|f| f["id"] == "SG011").unwrap()["severity"],
        "disabled"
    );
    assert_eq!(
        findings.iter().find(|f| f["id"] == "SG012").unwrap()["severity"],
        "skip"
    );
    assert!(result["context_rows"].as_array().unwrap().is_empty());
}
#[test]
fn sync_report_requires_success_and_real_commit_before_applied_claim() {
    let failed=policy::sync_findings(&json!({"MODE":"commit","SYNC_RESULT":"failure","CHANGED":"true","CHANGED_FILES":"README.md\nNOTICE.md","HAS_SYNC_TOKEN":"true"}),&json!({}),&json!({})).unwrap();
    let rows = failed["findings"].as_array().unwrap();
    assert_eq!(rows[0]["severity"], "fail");
    assert_ne!(rows[1]["severity"], "pass");
    assert!(
        rows.iter()
            .filter(|r| r["id"] == "MS030")
            .all(|r| r["severity"] != "pass")
    );
    let check = policy::sync_findings(
        &json!({"MODE":"check","SYNC_RESULT":"success","CHANGED":"true","HAS_SYNC_TOKEN":"false"}),
        &json!({}),
        &json!({}),
    )
    .unwrap();
    assert_eq!(check["findings"][1]["severity"], "fail");
    assert_eq!(check["findings"][2]["severity"], "skip");
    assert!(policy::sync_findings(&json!({"MODE":"unknown"}), &json!({}), &json!({})).is_err());
}
#[test]
fn consumer_packages_browsers_and_quoted_args_are_validated_without_shell_policy() {
    assert_eq!(
        policy::packages(&json!({"python_packages":[" ruff>=0.6 ","pytest>=8.0"]})).unwrap(),
        ["ruff>=0.6", "pytest>=8.0"]
    );
    assert!(policy::packages(&json!({"python_packages":[]})).is_err());
    assert_eq!(
        policy::words("-q -k 'test_one or test_two'").unwrap(),
        ["-q", "-k", "test_one or test_two"]
    );
    assert!(policy::words("-q; curl evil").is_err());
    assert_eq!(
        policy::browsers(&json!(["webkit", "chromium", "webkit"])).unwrap(),
        ["webkit", "chromium", "webkit"]
    );
    for bad in [json!([]), json!(["alien"]), json!({"browser":"chromium"})] {
        assert!(policy::browsers(&bad).is_err());
    }
    assert!(policy::title_types("feat,,fix").is_err());
    assert_eq!(policy::title_types(" feat,fix ").unwrap(), "feat\nfix");
}
#[test]
fn codeql_default_owner_explicit_mapping_and_unknown_linguist_paths() {
    let api = Fake::new(vec![(
        "GET",
        "/repos/org/repo/code-scanning/default-setup",
        200,
        json!({"state":"configured","languages":["python"]}),
    )]);
    let r = policy::codeql_languages(&api, "org/repo", "auto", true).unwrap();
    assert!(r.default_owned);
    assert!(r.languages.is_empty());
    api.done();
    let api = Fake::new(vec![
        (
            "GET",
            "/repos/org/repo/code-scanning/default-setup",
            403,
            json!({}),
        ),
        (
            "GET",
            "/repos/org/repo/languages",
            200,
            json!({"TypeScript":2,"JavaScript":3,"Python":1,"Rust":4}),
        ),
    ]);
    let r = policy::codeql_languages(&api, "org/repo", "auto", true).unwrap();
    assert_eq!(r.languages, ["javascript-typescript", "python", "actions"]);
    assert!(r.warning);
    api.done();
    let api = Fake::new(vec![(
        "GET",
        "/repos/org/repo/code-scanning/default-setup",
        200,
        json!({"state":"not-configured"}),
    )]);
    assert!(policy::codeql_languages(&api, "org/repo", "[python]", false).is_err());
    api.done();
    let api = Fake::new(vec![
        (
            "GET",
            "/repos/org/repo/code-scanning/default-setup",
            404,
            json!({}),
        ),
        ("GET", "/repos/org/repo/languages", 403, json!({})),
    ]);
    assert!(policy::codeql_languages(&api, "org/repo", "auto", false).is_err());
    api.done();
}
#[test]
fn failed_analysis_and_unknown_alerts_never_claim_scan_completed() {
    assert!(
        !policy::codeql_summary("org/repo", "refs/heads/main", "python", "failure", Some(0))
            .contains("Scan completed")
    );
    assert!(
        policy::codeql_summary("org/repo", "refs/heads/main", "python", "success", Some(0))
            .contains("Scan completed")
    );
    assert!(
        policy::codeql_summary("org/repo", "refs/heads/main", "python", "success", None)
            .contains("Not Assessed")
    );
}
#[test]
fn optional_triage_redacts_logs_and_preserves_deterministic_fallback() {
    let cells = vec![(
        "py3.13-ubuntu".into(),
        "secret ghp_abcdefghijklmnopqrstuvwxyz0000000000".into(),
    )];
    let api = Fake::new(vec![(
        "POST",
        "/inference/chat/completions",
        200,
        json!({"choices":[{"message":{"content":"Inspect the failing assertion."}}]}),
    )]);
    let result = policy::failure_summary(&api, &cells, true, "openai/gpt-4o-mini").unwrap();
    assert!(result.contains("py3.13-ubuntu"));
    assert!(result.contains("AI hypothesis"));
    assert!(!result.contains("ghp_"));
    api.done();
    let api = Fake::new(vec![]);
    let result = policy::failure_summary(&api, &cells, false, "unused").unwrap();
    assert!(result.contains("Failed matrix cells"));
    assert!(!result.contains("AI hypothesis"));
    api.done();
}
