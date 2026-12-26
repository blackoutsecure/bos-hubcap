use automation_application::{CommandOutput, Result, balena_publication as policy};
use automation_domain::PolicyError;
use serde_json::json;
use std::cell::RefCell;
struct Fake {
    calls: RefCell<Vec<Vec<String>>>,
    cached: Option<serde_json::Value>,
    cache_error: bool,
    push_ok: bool,
    push_text: String,
}
impl policy::Publisher for Fake {
    fn cached(&self, _: &str, _: &str) -> Result<Option<serde_json::Value>> {
        self.calls.borrow_mut().push(vec!["cache".into()]);
        if self.cache_error {
            Err(PolicyError("private-provider-body".into()))
        } else {
            Ok(self.cached.clone())
        }
    }
    fn command(&self, args: &[String]) -> Result<CommandOutput> {
        self.calls.borrow_mut().push(args.to_vec());
        Ok(CommandOutput {
            success: self.push_ok,
            exit_code: Some(if self.push_ok { 0 } else { 7 }),
            stdout: self.push_text.clone(),
            stderr: String::new(),
        })
    }
    fn note(&self, message: &str) {
        assert!(!message.contains("private-provider-body"));
        self.calls.borrow_mut().push(vec!["warning".into()]);
    }
}
fn fake() -> Fake {
    Fake {
        calls: RefCell::default(),
        cached: None,
        cache_error: false,
        push_ok: true,
        push_text: format!("Release: {} (id: 44)\n", "a".repeat(32)),
    }
}
fn options() -> policy::Options {
    policy::Options {
        fleet: "org/fleet".into(),
        source: "/tmp/workspace/src".into(),
        sha: "a".repeat(40),
        cache: true,
        layer_cache: true,
        debug: false,
        finalize: true,
    }
}
#[test]
fn cache_hit_reuses_and_only_draft_promotes() {
    let mut p = fake();
    p.cached = Some(json!({"id":33,"is_final":false}));
    let result = policy::publish(&p, &options()).unwrap();
    assert_eq!(result.release_id, "33");
    assert!(result.cache_hit);
    assert_eq!(
        *p.calls.borrow(),
        [vec!["cache"], vec!["release", "finalize", "33"]]
    );
    p.calls.borrow_mut().clear();
    let mut o = options();
    o.finalize = false;
    policy::publish(&p, &o).unwrap();
    assert_eq!(*p.calls.borrow(), [vec!["cache"]]);
}
#[test]
fn push_flag_order_ansi_last_id_fallback_and_unknown_are_explicit() {
    let mut p = fake();
    p.push_text = format!(
        "Release: {} (id: 3)\nRelease: \x1b[1m{}\x1b[0m (id: 44)\n",
        "b".repeat(32),
        "a".repeat(32)
    );
    let mut o = options();
    o.cache = false;
    o.finalize = false;
    o.layer_cache = false;
    o.debug = true;
    let result = policy::publish(&p, &o).unwrap();
    assert_eq!(result.release_id, "44");
    assert_eq!(
        *p.calls.borrow(),
        [vec![
            "push",
            "org/fleet",
            "--source",
            "/tmp/workspace/src",
            "--release-tag",
            "balena-ci-commit-sha",
            &"a".repeat(40),
            "--draft",
            "--nocache",
            "--debug"
        ]]
    );
    p.push_text = "Release ID: 7\nRelease ID: 8\n".into();
    assert_eq!(policy::publish(&p, &o).unwrap().release_id, "8");
    p.push_text = "Published, no identifiable release".into();
    let result = policy::publish(&p, &o).unwrap();
    assert_eq!(result.exit_code, 1);
    assert!(result.release_id.is_empty());
    p.push_ok = false;
    assert_eq!(policy::publish(&p, &o).unwrap().exit_code, 7);
}
#[test]
fn cache_read_error_is_not_a_miss_claim_but_preserves_authorized_push_fallback() {
    let mut p = fake();
    p.cache_error = true;
    let result = policy::publish(&p, &options()).unwrap();
    assert_eq!(result.release_id, "44");
    assert!(!result.cache_hit);
    assert_eq!(p.calls.borrow()[1], ["warning"]);
    p.cached = Some(json!({"id":"private-id","is_final":"false"}));
    p.cache_error = false;
    assert!(policy::publish(&p, &options()).is_err());
}
#[test]
fn preflight_platform_asset_digest_and_odata_are_source_bound() {
    policy::preflight(
        "synthetic-token",
        "org/fleet",
        ".",
        "balena-cloud.com",
        "v24.1.4",
        ["true", "false", "false", "true"],
    )
    .unwrap();
    assert!(
        policy::preflight(
            "a\nb",
            "org/fleet",
            ".",
            "balena-cloud.com",
            "v24.1.4",
            ["true"; 4]
        )
        .is_err()
    );
    assert!(
        policy::preflight(
            "token",
            "org/fleet",
            "../source",
            "balena-cloud.com",
            "v24.1.4",
            ["true"; 4]
        )
        .is_err()
    );
    assert!(
        policy::preflight(
            "token",
            "org/fleet",
            ".",
            "https://bad",
            "v24.1.4",
            ["true"; 4]
        )
        .is_err()
    );
    assert_eq!(
        policy::asset("v24.1.4", "macos", "aarch64").unwrap(),
        "balena-cli-v24.1.4-macOS-arm64-standalone.tar.gz"
    );
    assert!(policy::asset("v24.1.4", "windows", "x86_64").is_err());
    let body = json!({"assets":[{"name":"asset","digest":format!("sha256:{}","a".repeat(64))}]});
    assert_eq!(
        policy::asset_digest(&body, "asset").unwrap(),
        "a".repeat(64)
    );
    assert!(policy::asset_digest(&json!({"assets":[]}), "asset").is_err());
    let filter = policy::cache_query("org/fleet", &"a".repeat(40)).unwrap();
    assert!(filter.contains("status eq 'success'"));
    assert!(filter.contains("balena-ci-commit-sha"));
    assert!(filter.ends_with(&format!("'{}')", "a".repeat(40))));
    assert!(policy::cache_query("org/fleet", "x' or true").is_err());
}
