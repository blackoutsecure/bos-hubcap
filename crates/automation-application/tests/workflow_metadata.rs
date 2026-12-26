use automation_application::{HttpResponse, JsonHttp, Result, workflow_metadata as policy};
use serde_json::{Value, json};
use std::{cell::RefCell, collections::VecDeque};
struct Fake(RefCell<VecDeque<(&'static str, u16)>>, RefCell<Vec<Value>>);
impl JsonHttp for Fake {
    fn request(&self, m: &str, p: &str, payload: Option<&Value>) -> Result<HttpResponse> {
        assert_eq!(m, "POST");
        let (path, status) = self
            .0
            .borrow_mut()
            .pop_front()
            .expect("Unexpected duplicate/provider operation");
        assert_eq!(p, path);
        self.1.borrow_mut().push(payload.unwrap().clone());
        Ok(HttpResponse {
            status,
            body: json!({"message":"private-provider-response"}),
        })
    }
}
#[test]
fn proposed_name_is_source_literal_first_top_level_not_invented_yaml_semantics() {
    assert_eq!(policy::proposed_name("Explicit", None).unwrap(), "Explicit");
    assert_eq!(
        policy::proposed_name(
            "",
            Some("inputs:\n  name: nested\nname: 'My Action'  \nname: later")
        )
        .unwrap(),
        "My Action"
    );
    assert_eq!(
        policy::proposed_name("", Some("name: Raw # literal comment\n")).unwrap(),
        "Raw # literal comment"
    );
    assert_eq!(
        policy::proposed_name("", Some("name: |\n  Multi line")).unwrap(),
        "|"
    );
    assert!(policy::proposed_name("", Some("  name: nested")).is_err());
    assert!(policy::proposed_name("bad\ninjection", None).is_err());
}
#[test]
fn marketplace_ref_uses_pr_base_not_head_and_unknown_guard_is_not_ok() {
    assert_eq!(
        policy::guard_ref("", "pull_request_target", "main", "refs/pull/42/merge").unwrap(),
        "main"
    );
    assert_eq!(
        policy::guard_ref("pinned", "pull_request_target", "main", "other").unwrap(),
        "pinned"
    );
    assert!(policy::guard_ref("", "", "", "").is_err());
    assert!(!policy::guard_summary(&json!({"GUARD_OUTCOME":"failure"})).contains("OK —"));
    assert!(policy::guard_summary(&json!({"GUARD_OUTCOME":"success"})).contains("OK —"));
    assert!(
        policy::guard_summary(
            &json!({"VIOLATIONS":".github/workflows/evil.yml","GUARD_OUTCOME":"failure"})
        )
        .contains("FAIL")
    );
}
#[test]
fn monitor_admission_handles_comments_target_grammar_and_retry_bounds() {
    assert_eq!(
        policy::monitor_preflight(
            ".github/tracker.json",
            " #comment\nrelease.yml\nbuild.yaml",
            "false",
            "3"
        )
        .unwrap(),
        ["release.yml", "build.yaml"]
    );
    for (track, targets, retries) in [
        ("../private", "release.yml", "3"),
        ("track", "../bad.yml", "3"),
        ("track", "a.yml\na.yml", "3"),
        ("track", "a.yml", "0"),
        ("track", "a.yml", "11"),
    ] {
        assert!(policy::monitor_preflight(track, targets, "false", retries).is_err());
    }
}
#[test]
fn dispatch_acknowledged_prefix_is_preserved_and_uncertainty_never_retried() {
    let api = Fake(
        RefCell::new(VecDeque::from([
            ("/repos/org/repo/actions/workflows/a.yml/dispatches", 204),
            ("/repos/org/repo/actions/workflows/b.yml/dispatches", 503),
        ])),
        RefCell::default(),
    );
    let r = policy::dispatch(
        &api,
        "org/repo",
        "dev",
        &["a.yml".into(), "b.yml".into(), "c.yml".into()],
    )
    .unwrap();
    assert_eq!(r.dispatched, ["a.yml"]);
    assert_eq!(r.problem, Some("unknown"));
    assert!(api.0.borrow().is_empty());
    assert!(
        api.1
            .borrow()
            .iter()
            .all(|body| body == &json!({"ref":"dev"}))
    );
    let api = Fake(
        RefCell::new(VecDeque::from([(
            "/repos/org/repo/actions/workflows/a.yml/dispatches",
            403,
        )])),
        RefCell::default(),
    );
    assert_eq!(
        policy::dispatch(&api, "org/repo", "main", &["a.yml".into()])
            .unwrap()
            .problem,
        Some("rejected")
    );
}
#[test]
fn monitor_message_is_two_literal_passes_and_missing_metadata_does_not_commit() {
    assert_eq!(
        policy::monitor_message("chore: {repo} {version}", "pkg/{version}", "1.2.3").unwrap(),
        "chore: pkg/1.2.3 1.2.3"
    );
    assert!(policy::monitor_message("chore: {repo} {version}", "", "1.2.3").is_err());
    assert!(policy::monitor_message("chore: {repo} {version}", "pkg", "bad\nvalue").is_err());
}
#[test]
fn metadata_token_precedence_preserves_dry_run_without_invented_write_scope() {
    let flags = json!({"HAS_APP_TOKEN":"true","HAS_ADMIN_PAT":"true","HAS_RELEASE_PAT":"true","DRY_RUN":"false"});
    let t = policy::metadata_token(&flags).unwrap();
    assert_eq!(t.source, "GATEWALL_APP");
    assert_eq!(t.mode, "write");
    assert!(t.available);
    let t = policy::metadata_token(
        &json!({"HAS_ADMIN_PAT":"true","HAS_RELEASE_PAT":"true","DRY_RUN":"true"}),
    )
    .unwrap();
    assert_eq!(t.source, "REPO_ADMIN_PAT");
    assert_eq!(t.mode, "dry-run");
    let t = policy::metadata_token(&json!({"DRY_RUN":"true"})).unwrap();
    assert_eq!(t.source, "GITHUB_TOKEN");
    assert_eq!(t.mode, "dry-run");
    assert!(
        !policy::metadata_token(&json!({"DRY_RUN":"false"}))
            .unwrap()
            .available
    );
    assert!(policy::metadata_token(&json!({"HAS_APP_TOKEN":"unknown"})).is_err());
}
#[test]
fn all_wrappers_distinguish_missing_outcomes_from_success_and_escape_markup() {
    assert!(
        policy::monitor_summary(&json!({"DISCOVER_OUTCOME":"failure"})).contains("Not Assessed")
    );
    assert!(
        policy::preview_summary(
            &json!({"ICON":"a|b","RENDER_OUTCOME":"failure","UPLOAD_OUTCOME":"skipped"})
        )
        .contains("Not Assessed")
    );
    assert!(policy::preview_summary(&json!({"ICON":"a|b"})).contains("a\\|b"));
}
