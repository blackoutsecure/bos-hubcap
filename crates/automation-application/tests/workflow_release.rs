use automation_application::{
    Command, CommandOutput, CommandRunner, HttpResponse, JsonHttp, Result,
    workflow_release as policy,
};
use serde_json::{Value, json};
use std::{cell::RefCell, collections::VecDeque};
#[test]
fn shared_publication_gate_preserves_override_and_exact_default_branch_context() {
    use automation_application::release_metadata::publication_gate;
    for (flag, event, reference, default, expected) in [
        ("true", "pull_request", "refs/pull/1/merge", "main", true),
        ("false", "push", "refs/heads/main", "main", false),
        ("", "push", "refs/heads/main", "main", true),
        ("", "push", "refs/heads/dev", "main", false),
        ("", "push", "refs/heads/dev", "dev", true),
        ("", "schedule", "refs/heads/main", "main", false),
        ("", "push", "refs/heads/", "", false),
    ] {
        assert_eq!(
            publication_gate(flag, event, reference, default).unwrap(),
            expected
        );
    }
    for flag in [" true", "TRUE", "auto", "unknown"] {
        assert!(publication_gate(flag, "push", "refs/heads/main", "main").is_err());
    }
}
struct Http(RefCell<VecDeque<(&'static str, &'static str, u16, Value)>>);
impl JsonHttp for Http {
    fn request(&self, m: &str, p: &str, _: Option<&Value>) -> Result<HttpResponse> {
        let (method, path, status, body) = self
            .0
            .borrow_mut()
            .pop_front()
            .expect("Unexpected provider operation");
        assert_eq!((m, p), (method, path));
        Ok(HttpResponse { status, body })
    }
}
struct Git(RefCell<VecDeque<(Vec<String>, i32, String)>>);
impl CommandRunner for Git {
    fn run(&self, c: &Command, _: &str) -> Result<CommandOutput> {
        let Command::Argv(a) = c else {
            panic!("No shell")
        };
        let (args, code, stdout) = self
            .0
            .borrow_mut()
            .pop_front()
            .expect("Unexpected Git operation");
        assert_eq!(*a, args);
        Ok(CommandOutput {
            success: code == 0,
            exit_code: Some(code),
            stdout,
            stderr: String::new(),
        })
    }
}
fn git(sha: &str, head: &str, tag_status: i32) -> Git {
    Git(RefCell::new(VecDeque::from([
        (
            [
                "git",
                "fetch",
                "origin",
                "refs/heads/main:refs/remotes/origin/main",
                "--tags",
                "--quiet",
            ]
            .map(str::to_owned)
            .to_vec(),
            0,
            String::new(),
        ),
        (
            ["git", "rev-parse", "origin/main"]
                .map(str::to_owned)
                .to_vec(),
            0,
            sha.into(),
        ),
        (
            ["git", "rev-parse", "HEAD"].map(str::to_owned).to_vec(),
            0,
            head.into(),
        ),
        (
            ["git", "show-ref", "--verify", "--quiet", "refs/tags/v1.2.3"]
                .map(str::to_owned)
                .to_vec(),
            tag_status,
            String::new(),
        ),
    ])))
}
#[test]
fn artifact_tag_origin_and_leaf_admission_do_not_invent_release_authority() {
    let result = policy::artifact_tag("", "push", "tag", "v1.2.3-alpha+build", "").unwrap();
    assert_eq!(result["version"], "1.2.3-alpha+build");
    assert_eq!(result["source"], "push.tag");
    assert!(policy::artifact_tag("", "push", "branch", "main", "").is_err());
    assert!(policy::artifact_tag("", "workflow_dispatch", "", "", "").is_err());
    assert!(policy::artifact_tag(" v1.2.3", "release", "", "", "v1.2.3").is_err());
    policy::leaf_preflight("nightly", "", "legacy").unwrap();
    assert!(policy::leaf_preflight("tag\ninjection", "", "true").is_err());
    assert!(policy::leaf_preflight("tag", "unknown", "true").is_err());
    assert_eq!(policy::prerelease("false", "true").unwrap(), "false");
    assert!(policy::prerelease("", "").is_err());
}
#[test]
fn source_release_gate_is_first_recent_stable_candidate_and_reachability_only() {
    let releases = json!([
        {"tag_name":"v9","draft":true,"prerelease":false,"published_at":"2026-11-10T18:00:00Z"},
        {"tag_name":"v3","draft":false,"prerelease":false,"published_at":"2026-11-10T17:00:00+00:00"},
        {"tag_name":"v2","draft":false,"prerelease":false,"published_at":"2026-11-10T16:00:00Z"},
    ]);
    let now = chrono::DateTime::parse_from_rfc3339("2026-11-10T18:00:00Z")
        .unwrap()
        .timestamp();
    for (status, ok) in [
        ("ahead", true),
        ("identical", true),
        ("behind", false),
        ("unknown", false),
    ] {
        let http = Http(RefCell::new(VecDeque::from([
            (
                "GET",
                "/repos/org/repo/releases?per_page=30",
                200,
                releases.clone(),
            ),
            (
                "GET",
                "/repos/org/repo/compare/v3...dev",
                200,
                json!({"status":status}),
            ),
        ])));
        assert_eq!(
            policy::source_release(&http, "org/repo", "dev", "true", "2", now).is_ok(),
            ok
        );
        assert!(http.0.borrow().is_empty());
    }
    let http = Http(RefCell::new(VecDeque::new()));
    assert_eq!(
        policy::source_release(&http, "org/repo", "dev", "false", "bad", now).unwrap(),
        None
    );
    assert!(http.0.borrow().is_empty());
    assert!(policy::source_release(&http, "org/repo", "dev", "unknown", "2", now).is_err());
}
#[test]
fn extras_order_boolean_and_workflow_path_guards_are_explicit() {
    let extra = policy::promotion_extras("NOTICE\n#comment\nREADME.md", "true", "true").unwrap();
    assert_eq!(
        &extra[..3],
        ["NOTICE", "README.md", ".github/dependabot.yml"]
    );
    assert_eq!(extra.last().unwrap(), ".github/PULL_REQUEST_TEMPLATE");
    for bad in [
        "../private",
        "/private",
        ".github/workflows/test.yml",
        "*.rs",
    ] {
        assert!(policy::promotion_extras(bad, "false", "false").is_err());
    }
    assert!(policy::promotion_extras("NOTICE", "yes", "false").is_err());
}
#[test]
fn hub_guard_exact_main_dry_and_atomic_tag_only_plans() {
    assert!(policy::hub_preflight("refs/heads/dev", "main").is_err());
    assert!(policy::hub_preflight("refs/heads/main", "dev").is_err());
    policy::hub_preflight("refs/heads/main", "main").unwrap();
    let sha = "a".repeat(40);
    let readonly = git(&sha, &sha, 1);
    let plan = policy::hub_tag_plan(&readonly, "v1.2.3", &sha, "true", "true").unwrap();
    assert!(plan.is_empty());
    assert!(readonly.0.borrow().is_empty());
    let readonly = git(&sha, &sha, 1);
    let plan = policy::hub_tag_plan(&readonly, "v1.2.3", &sha, "true", "false").unwrap();
    assert_eq!(
        plan.last().unwrap(),
        &[
            "git",
            "push",
            "--atomic",
            "origin",
            "refs/tags/v1.2.3",
            "+refs/tags/v1"
        ]
        .map(str::to_owned)
    );
    assert!(plan.iter().all(|args| {
        !args
            .iter()
            .any(|a| a.starts_with("refs/heads/") || a.contains("dev"))
    }));
    let readonly = git(&sha, &sha, 1);
    let plan = policy::hub_tag_plan(&readonly, "v1.2.3", &sha, "false", "false").unwrap();
    assert_eq!(
        plan.last().unwrap(),
        &["git", "push", "origin", "refs/tags/v1.2.3"].map(str::to_owned)
    );
}
#[test]
fn stale_duplicate_and_unassessed_git_state_never_produce_a_mutation_plan() {
    let sha = "a".repeat(40);
    for status in [0, 2] {
        assert!(
            policy::hub_tag_plan(&git(&sha, &sha, status), "v1.2.3", &sha, "false", "false")
                .is_err()
        );
    }
    assert!(
        policy::hub_tag_plan(
            &git(&sha, &"b".repeat(40), 1),
            "v1.2.3",
            &sha,
            "false",
            "false"
        )
        .is_err()
    );
    assert!(policy::hub_tag_plan(&git(&sha, &sha, 1), "dev", &sha, "true", "false").is_err());
}
#[test]
fn summaries_use_actual_publisher_outcome_and_escape_untrusted_values() {
    let bad = json!({"TAG_NAME":"v1|bad","RELEASE_ID":"1","RELEASE_URL":"javascript:alert(1)","RELEASE_OUTCOME":"failure","PRERELEASE":"false"});
    let result = policy::leaf_summary(&bad);
    assert!(result.contains("Not Assessed"));
    assert!(!result.contains("](javascript:"));
    assert!(result.contains("\\|"));
    let result = policy::promotion_summary(
        &json!({"TAG_NAME":"v1.2.3","AUTO_RESOLVED":"true","PREVIOUS_TAG":"v1.2.2","PROMOTED":"false","PROMOTE_OUTCOME":"failure","REMOVED_PATHS":"```injected\nREADME.md"}),
    );
    assert!(result.contains("patch-bump"));
    assert!(result.contains("Not Assessed"));
    assert!(!result.contains("\n```injected"));
}
