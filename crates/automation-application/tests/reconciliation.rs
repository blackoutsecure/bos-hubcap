use automation_application::{
    HttpResponse, JsonHttp, Result,
    fanout::{self, Options},
    remediation::{self, PatchPublisher},
    resolver,
};
use automation_domain::PolicyError;
use serde_json::{Value, json};
use std::{cell::RefCell, collections::VecDeque};

struct FakeHttp {
    expected: RefCell<VecDeque<(&'static str, &'static str, u16, Value)>>,
    calls: RefCell<Vec<(String, String, Option<Value>)>>,
}
impl FakeHttp {
    fn new(rows: Vec<(&'static str, &'static str, u16, Value)>) -> Self {
        Self {
            expected: RefCell::new(rows.into()),
            calls: RefCell::default(),
        }
    }
    fn finished(&self) {
        assert!(
            self.expected.borrow().is_empty(),
            "Unconsumed protocol expectation"
        );
    }
}
impl JsonHttp for FakeHttp {
    fn request(&self, method: &str, path: &str, payload: Option<&Value>) -> Result<HttpResponse> {
        let Some((m, p, status, body)) = self.expected.borrow_mut().pop_front() else {
            panic!("Unexpected HTTP request {method} {path}")
        };
        assert_eq!(method, m);
        assert_eq!(path, p);
        self.calls
            .borrow_mut()
            .push((method.into(), path.into(), payload.cloned()));
        Ok(HttpResponse { status, body })
    }
}
struct FakePatch {
    calls: RefCell<usize>,
    fail: bool,
}
impl PatchPublisher for FakePatch {
    fn publish_patch(&self, _: &str, branch: &str, _: &str, patch: &str) -> Result<()> {
        *self.calls.borrow_mut() += 1;
        assert!(branch.starts_with("blackout-secure/remediation/"));
        assert_eq!(patch, "synthetic-patch");
        if self.fail {
            Err(PolicyError("synthetic blocked patch".into()))
        } else {
            Ok(())
        }
    }
}
fn recommendation() -> Value {
    json!({"finding_key":"rule 1","recommendation":"Review","patch_status":"validated","patch":"synthetic-patch"})
}
#[test]
fn empty_and_notify_never_apply_or_create() {
    let http = FakeHttp::new(vec![]);
    let git = FakePatch {
        calls: RefCell::default(),
        fail: false,
    };
    assert!(
        remediation::reconcile(&http, &git, vec![], "org/repo", "notify", "main", &[])
            .unwrap()
            .is_empty()
    );
    let http = FakeHttp::new(vec![(
        "GET",
        "/repos/org/repo/pulls?state=open&per_page=100",
        200,
        json!([]),
    )]);
    let result = remediation::reconcile(
        &http,
        &git,
        vec![recommendation()],
        "org/repo",
        "notify",
        "main",
        &[],
    )
    .unwrap();
    assert_eq!(result[0]["status"], "no_pr");
    assert_eq!(*git.calls.borrow(), 0);
    http.finished();
}
#[test]
fn existing_legacy_pr_is_linked_instead_of_created() {
    // Source marker grammar does not accept a raw space in legacy keys.
    let mut item = recommendation();
    item["finding_key"] = json!("legacy");
    let http = FakeHttp::new(vec![(
        "GET",
        "/repos/org/repo/pulls?state=open&per_page=100",
        200,
        json!([{"number":7,"body":"<!-- blackout-secure-remediation:legacy -->","html_url":"https://github.com/org/repo/pull/7"}]),
    )]);
    let git = FakePatch {
        calls: RefCell::default(),
        fail: false,
    };
    let result =
        remediation::reconcile(&http, &git, vec![item], "org/repo", "notify", "main", &[]).unwrap();
    assert_eq!(result[0]["status"], "no_update_needed");
    assert_eq!(*git.calls.borrow(), 0);
    http.finished();
}
#[test]
fn draft_pr_and_duplicate_key_reuse_no_auto_merge() {
    let item = recommendation();
    let http = FakeHttp::new(vec![
        (
            "GET",
            "/repos/org/repo/pulls?state=open&per_page=100",
            200,
            json!([]),
        ),
        (
            "POST",
            "/repos/org/repo/pulls",
            201,
            json!({"number":8,"html_url":"https://github.com/org/repo/pull/8","body":format!("recommendation_hash: {}",remediation::hash(&item))}),
        ),
    ]);
    let git = FakePatch {
        calls: RefCell::default(),
        fail: false,
    };
    let result = remediation::reconcile(
        &http,
        &git,
        vec![item.clone(), item],
        "org/repo",
        "draft_pr",
        "main",
        &[],
    )
    .unwrap();
    assert_eq!(result[0]["status"], "pr_created");
    assert_eq!(result[1]["status"], "existing_pr_linked");
    assert_eq!(*git.calls.borrow(), 1);
    assert_eq!(http.calls.borrow()[1].2.as_ref().unwrap()["draft"], true);
    http.finished();
}
#[test]
fn invalid_patch_reports_blocked_and_no_pr_request() {
    let http = FakeHttp::new(vec![(
        "GET",
        "/repos/org/repo/pulls?state=open&per_page=100",
        200,
        json!([]),
    )]);
    let git = FakePatch {
        calls: RefCell::default(),
        fail: true,
    };
    let result = remediation::reconcile(
        &http,
        &git,
        vec![recommendation()],
        "org/repo",
        "pr",
        "main",
        &[],
    )
    .unwrap();
    assert_eq!(result[0]["status"], "blocked");
    http.finished();
}
fn options() -> Options {
    Options {
        organization: "org".into(),
        kicker: "gatekeeper".into(),
        filter: "".into(),
        inputs: json!({}),
        include_forks: false,
        include_archived: false,
        dry_run: true,
        audit: "off".into(),
        seed_source: Some("synthetic kicker".into()),
    }
}
fn repo() -> Value {
    json!({"full_name":"org/repo","owner":{"login":"org"},"fork":false,"archived":false,"disabled":false,"default_branch":"main"})
}
#[test]
fn discovery_errors_and_empty_org_never_succeed() {
    for (status, body) in [(403, json!({})), (200, json!({"repositories":[]}))] {
        let http = FakeHttp::new(vec![(
            "GET",
            "/installation/repositories?per_page=100&page=1",
            status,
            body,
        )]);
        assert!(fanout::fanout(&http, None::<&FakeHttp>, &options()).is_err());
        http.finished();
    }
}
#[test]
fn opt_out_prevents_seed_and_dispatch_even_in_dry_run() {
    let http = FakeHttp::new(vec![
        (
            "GET",
            "/installation/repositories?per_page=100&page=1",
            200,
            json!({"repositories":[repo()]}),
        ),
        (
            "GET",
            "/repos/org/repo/actions/variables/AUTO_HUB_SYNC",
            200,
            json!({"value":"false"}),
        ),
    ]);
    let seed = FakeHttp::new(vec![]);
    let result = fanout::fanout(&http, Some(&seed), &options()).unwrap();
    assert_eq!(result.skipped, 1);
    assert_eq!(result.dispatched, 0);
    assert_eq!(result.seeded, 0);
    http.finished();
    seed.finished();
}
#[test]
fn dry_run_missing_kicker_never_writes_or_dispatches() {
    let http = FakeHttp::new(vec![
        (
            "GET",
            "/installation/repositories?per_page=100&page=1",
            200,
            json!({"repositories":[repo()]}),
        ),
        (
            "GET",
            "/repos/org/repo/actions/variables/AUTO_HUB_SYNC",
            404,
            json!({}),
        ),
        (
            "GET",
            "/repos/org/repo/actions/workflows/bos-universal-gatekeeper-kicker.yml",
            404,
            json!({}),
        ),
    ]);
    let seed = FakeHttp::new(vec![]);
    let result = fanout::fanout(&http, Some(&seed), &options()).unwrap();
    assert_eq!(result.seeded, 1);
    assert_eq!(result.dispatched, 0);
    http.finished();
    seed.finished();
}
#[test]
fn resolver_falls_back_to_tags_and_peels_only_to_commit() {
    let http = FakeHttp::new(vec![
        (
            "GET",
            "/repos/org/repo/releases?per_page=100&page=1",
            200,
            json!([]),
        ),
        (
            "GET",
            "/repos/org/repo/tags?per_page=100&page=1",
            200,
            json!([{"name":"v1.0.0"}]),
        ),
        (
            "GET",
            "/repos/org/repo/git/ref/tags/v1.0.0",
            200,
            json!({"object":{"type":"tag","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}),
        ),
        (
            "GET",
            "/repos/org/repo/git/tags/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            200,
            json!({"object":{"type":"commit","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}),
        ),
    ]);
    let result = resolver::resolve(&http, "org/repo", "auto", "auto", "").unwrap();
    assert_eq!(result["source"], "tags");
    assert_eq!(result["published_at"], "");
    assert_eq!(result["sha"], "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    http.finished();
}

#[test]
fn seeding_uses_only_seed_port_and_never_dispatches_the_new_target() {
    let dispatch = FakeHttp::new(vec![
        (
            "GET",
            "/installation/repositories?per_page=100&page=1",
            200,
            json!({"repositories":[repo()]}),
        ),
        (
            "GET",
            "/repos/org/repo/actions/variables/AUTO_HUB_SYNC",
            404,
            json!({}),
        ),
        (
            "GET",
            "/repos/org/repo/actions/workflows/bos-universal-gatekeeper-kicker.yml",
            404,
            json!({}),
        ),
    ]);
    let seed = FakeHttp::new(vec![
        (
            "GET",
            "/repos/org/repo/pulls?state=open&head=org:chore%2Fseed-bos-universal-gatekeeper-kicker",
            200,
            json!([]),
        ),
        (
            "GET",
            "/repos/org/repo/git/ref/heads/main",
            200,
            json!({"object":{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}),
        ),
        ("POST", "/repos/org/repo/git/refs", 201, json!({})),
        (
            "GET",
            "/repos/org/repo/contents/.github/workflows/bos-universal-gatekeeper-kicker.yml?ref=chore%2Fseed-bos-universal-gatekeeper-kicker",
            404,
            json!({}),
        ),
        (
            "PUT",
            "/repos/org/repo/contents/.github/workflows/bos-universal-gatekeeper-kicker.yml",
            201,
            json!({}),
        ),
        (
            "POST",
            "/repos/org/repo/pulls",
            201,
            json!({"number":9,"html_url":"https://github.com/org/repo/pull/9"}),
        ),
    ]);
    let mut options = options();
    options.dry_run = false;
    let result = fanout::fanout(&dispatch, Some(&seed), &options).unwrap();
    assert_eq!((result.seeded, result.dispatched, result.failed), (1, 0, 0));
    assert!(dispatch.calls.borrow().iter().all(|(m, _, _)| m == "GET"));
    assert_eq!(
        seed.calls.borrow().last().unwrap().2.as_ref().unwrap()["base"],
        "main"
    );
    dispatch.finished();
    seed.finished();
}

#[test]
fn audit_block_uses_heuristic_but_never_turns_missing_content_secure() {
    use base64::Engine;
    let http = FakeHttp::new(vec![
        (
            "GET",
            "/installation/repositories?per_page=100&page=1",
            200,
            json!({"repositories":[repo()]}),
        ),
        (
            "GET",
            "/repos/org/repo/actions/variables/AUTO_HUB_SYNC",
            404,
            json!({}),
        ),
        (
            "GET",
            "/repos/org/repo/actions/workflows/bos-universal-gatekeeper-kicker.yml",
            200,
            json!({}),
        ),
        (
            "GET",
            "/repos/org/repo/contents/.github/workflows/bos-universal-gatekeeper-kicker.yml?ref=main",
            200,
            json!({"content":base64::engine::general_purpose::STANDARD.encode("on:\n  workflow_dispatch:\n")}),
        ),
    ]);
    let mut options = options();
    options.audit = "block".into();
    options.dry_run = false;
    let result = fanout::fanout(&http, None::<&FakeHttp>, &options).unwrap();
    assert_eq!((result.skipped, result.dispatched), (1, 0));
    assert_eq!(result.targets[0].audit, "insecure");
    http.finished();
    assert_eq!(fanout::audit(None), "unknown");
}

struct FakeGit {
    calls: RefCell<Vec<Vec<String>>>,
}
impl automation_application::CommandRunner for FakeGit {
    fn run(
        &self,
        command: &automation_application::Command,
        _: &str,
    ) -> Result<automation_application::CommandOutput> {
        let automation_application::Command::Argv(args) = command else {
            panic!("No shell permitted for maintenance proposals")
        };
        self.calls.borrow_mut().push(args.clone());
        Ok(automation_application::CommandOutput {
            success: true,
            exit_code: Some(0),
            stderr: String::new(),
            stdout: if args.get(1).is_some_and(|s| s == "ls-remote") {
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\trefs/heads/automation/action-pins\n"
                    .into()
            } else {
                String::new()
            },
        })
    }
}
#[test]
fn maintenance_proposal_refreshes_lease_stages_tracked_only_and_reuses_pr() {
    let git = FakeGit {
        calls: RefCell::default(),
    };
    let http = FakeHttp::new(vec![(
        "GET",
        "/repos/org/repo/pulls?head=org:automation/action-pins&state=open&per_page=100",
        200,
        json!([{"number":1,"html_url":"https://github.com/org/repo/pull/1"}]),
    )]);
    automation_application::maintenance_pr::propose(
        &git,
        &http,
        automation_application::maintenance_pr::Kind::Pins,
        "org/repo",
        "main",
        "",
    )
    .unwrap();
    let calls = git.calls.borrow();
    assert!(
        calls
            .iter()
            .any(|args| args == &["git", "add", "-u", "--", ".github", "sync-files"])
    );
    assert_eq!(
        calls.last().unwrap(),
        &[
            "git",
            "push",
            "--force-with-lease=refs/heads/automation/action-pins:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "origin",
            "automation/action-pins"
        ]
    );
    http.finished();
}
#[test]
fn malformed_mutation_acknowledgment_is_not_a_success() {
    let git = FakeGit {
        calls: RefCell::default(),
    };
    let http = FakeHttp::new(vec![
        (
            "GET",
            "/repos/org/repo/pulls?head=org:automation/action-pins&state=open&per_page=100",
            200,
            json!([]),
        ),
        ("POST", "/repos/org/repo/pulls", 201, json!({})),
    ]);
    assert!(
        automation_application::maintenance_pr::propose(
            &git,
            &http,
            automation_application::maintenance_pr::Kind::Pins,
            "org/repo",
            "main",
            ""
        )
        .is_err()
    );
    http.finished();
}
