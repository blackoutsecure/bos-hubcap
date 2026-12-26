use automation_application::{HttpResponse, JsonHttp, Result, workflow_orchestration as policy};
use serde_json::{Value, json};
use std::{cell::RefCell, collections::VecDeque};
struct Fake(RefCell<VecDeque<(&'static str, &'static str, u16, Value)>>);
impl JsonHttp for Fake {
    fn request(&self, m: &str, p: &str, payload: Option<&Value>) -> Result<HttpResponse> {
        let (method, path, status, body) = self
            .0
            .borrow_mut()
            .pop_front()
            .expect("Unexpected provider operation/retry");
        assert_eq!((m, p), (method, path));
        if m == "POST" {
            assert_eq!(
                payload.unwrap(),
                &json!({"ref":"main","inputs":{"kicker":"gatekeeper","dry_run":"false"}})
            );
        }
        Ok(HttpResponse { status, body })
    }
}
#[test]
fn all_manual_operations_have_source_gate_levels_and_unknown_never_reaches_sync() {
    for (op, level) in [
        ("full", "high"),
        ("release_only", "high"),
        ("marketplace_release", "high"),
        ("sync_only", "standard"),
        ("metadata", "standard"),
        ("security_only", "low"),
        ("marketplace_validate", "low"),
        ("action_test", "low"),
    ] {
        assert_eq!(policy::gate_level("workflow_dispatch", op).unwrap(), level);
    }
    assert_eq!(policy::gate_level("push", "").unwrap(), "automatic");
    assert!(policy::gate_level("workflow_dispatch", "unknown").is_err());
    assert!(policy::gate_level("unknown", "full").is_err());
}
#[test]
fn dispatch_flags_and_weekly_force_are_exact_and_semantically_consistent() {
    let full = policy::dispatch_route("workflow_dispatch", "", "full", "true", "false").unwrap();
    assert_eq!(full["run_publish"], "true");
    assert_eq!(full["run_security"], "true");
    assert_eq!(full["force"], "true");
    let only =
        policy::dispatch_route("workflow_dispatch", "", "security_only", "false", "false").unwrap();
    assert_eq!(only["run_publish"], "false");
    assert_eq!(only["run_security"], "true");
    assert_eq!(
        policy::dispatch_route("schedule", "41 3 * * 0", "", "", "false").unwrap()["force"],
        "true"
    );
    assert_eq!(
        policy::dispatch_route("schedule", "17 */6 * * *", "", "", "false").unwrap()["force"],
        "false"
    );
    assert!(policy::validate_route("metadata", "main", "true", "false").is_err());
    assert!(policy::validate_route("full", "alias", "true", "true").is_err());
    assert!(policy::dispatch_route("workflow_dispatch", "", "full", "unknown", "false").is_err());
}
#[test]
fn relevance_matches_bash_glob_semantics_not_gitignore_brace_or_recursive_shortcuts() {
    for (pattern, path, expected) in [
        ("src/**", "src/deep/file.rs", true),
        ("*.md", "docs/deep/README.md", true),
        ("**/*.md", "README.md", false),
        ("**/*.md", "docs/README.md", true),
        ("file?.txt", "file1.txt", true),
        ("[ab].txt", "a.txt", true),
        ("[!a].txt", "b.txt", true),
        ("*.{yml,yaml}", "flow.yml", false),
        ("*.{yml,yaml}", "flow.{yml,yaml}", true),
        ("[[:digit:]].txt", "1.txt", true),
    ] {
        assert_eq!(
            policy::glob_match(pattern, path).unwrap(),
            expected,
            "{pattern} / {path}"
        );
    }
    assert!(
        policy::path_matches(
            &["src/**".into()],
            ".github/bos-universal-config.json",
            &[".github/bos-universal-config.json".into()]
        )
        .unwrap()
    );
    assert!(
        !policy::path_matches(&["src/**".into()], ".github/bos-universal-config.json", &[])
            .unwrap()
    );
    assert!(
        policy::configured_patterns(&json!({"launchpad":{"triggers":{"push_paths":42}}})).is_err()
    );
    assert_eq!(policy::configured_patterns(&json!({})).unwrap(), None);
}
#[test]
fn selected_route_skips_unknowns_and_stale_controlling_inputs_are_not_completed() {
    let base = json!({"OPERATION":"metadata","TARGET_REF":"main","PARSE_RESULT":"success","METADATA_RESULT":"success"});
    assert_eq!(policy::route_verdict(&base).unwrap(), "complete");
    for outcome in ["skipped", "failure", "cancelled", "unknown", ""] {
        let mut i = base.clone();
        i["METADATA_RESULT"] = json!(outcome);
        assert!(policy::route_verdict(&i).is_err());
    }
    assert_eq!(policy::route_verdict(&json!({"OPERATION":"full","PARSE_RESULT":"skipped","SYNC_DEV_CHANGED":".github/bos-universal-config.json"})).unwrap(),"deferred");
    assert!(
        policy::route_verdict(
            &json!({"OPERATION":"full","PARSE_RESULT":"skipped","SYNC_DEV_CHANGED":"README.md"})
        )
        .is_err()
    );
    assert_eq!(
        policy::route_verdict(&json!({"OPERATION":"sync_only","SYNC_DEV_RESULT":"success"}))
            .unwrap(),
        "sync-complete"
    );
}
#[test]
fn missing_failed_or_empty_release_producer_never_becomes_an_empty_success_report() {
    let original = json!([{"id":"RV001","severity":"skip","control":"Disabled by policy"}]);
    assert_eq!(
        policy::release_findings("success", "success", &original.to_string()),
        original
    );
    for (status, cfg, raw) in [
        ("failure", "success", ""),
        ("skipped", "failure", "[]"),
        ("success", "success", "[]"),
        ("success", "success", "{bad"),
        ("success", "success", "[\"invalid\"]"),
    ] {
        let r = policy::release_findings(status, cfg, raw);
        assert_eq!(r[0]["severity"], "fail");
        assert_eq!(r[0]["id"], "RV000");
    }
}
#[test]
fn fixed_hub_handoff_has_exact_payload_and_no_uncertain_retry() {
    for status in [204, 403, 500] {
        let api = Fake(RefCell::new(VecDeque::from([(
            "POST",
            "/repos/org/hub/actions/workflows/bos-org-kicker-fanout.yml/dispatches",
            status,
            json!({}),
        )])));
        assert_eq!(
            policy::propagate(&api, "org/hub", "main").is_ok(),
            status == 204
        );
        assert!(api.0.borrow().is_empty());
    }
    let api = Fake(RefCell::default());
    assert!(policy::propagate(&api, "org/hub", "dev").is_err());
}
#[test]
fn smoke_is_nonmutating_identity_only_and_unknown_capability_is_rejected() {
    let api = Fake(RefCell::new(VecDeque::from([(
        "GET",
        "/installation/repositories",
        200,
        json!({"total_count":0,"repositories":[]}),
    )])));
    policy::smoke(&api, "security").unwrap();
    assert!(api.0.borrow().is_empty());
    let api = Fake(RefCell::default());
    assert!(policy::smoke(&api, "all-powerful").is_err());
    let api = Fake(RefCell::new(VecDeque::from([(
        "GET",
        "/installation/repositories",
        200,
        json!({"total_count":"unknown"}),
    )])));
    assert!(policy::smoke(&api, "release").is_err());
}
