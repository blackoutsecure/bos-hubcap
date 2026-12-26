use automation_application::{HttpResponse, JsonHttp, Result, workflow_delivery::*};
use serde_json::{Value, json};
use std::cell::RefCell;

#[test]
fn docker_namespace_preference_and_matrix_preserve_source_order_and_runner_shapes() {
    assert_eq!(
        docker_namespace("", " company ").unwrap(),
        ("company".into(), true)
    );
    assert!(docker_namespace(" ", "valid-secret-fallback").is_err());
    assert_eq!(
        docker_image(" docker.io ", "company", " receiver ").unwrap(),
        "docker.io/company/receiver"
    );
    let input = json!({
        "PUSH":"true","IMAGE_VERSION":"1.2.3","BUILD_DATE":"2026-11-10",
        "AUTO_RESOLVE":"false","INPUT_MULTI_ARCH":"true","INPUT_EXTRA_TAGS":"stable\nedge",
        "VARS_RUNNER_X64":"[\"self-hosted\",\"Linux\",\"X64\"]",
        "VARS_RUNNER_ARM64":"ubuntu-arm"
    });
    let resolved = docker_resolve(&input).unwrap();
    assert_eq!(resolved["matrix"]["include"][0]["arch"], "amd64");
    assert_eq!(
        resolved["matrix"]["include"][0]["runner"],
        json!(["self-hosted", "Linux", "X64"])
    );
    assert_eq!(resolved["matrix"]["include"][1]["runner"], "ubuntu-arm");
    assert_eq!(resolved["extra_tags"], "stable\nedge");
    let mut invalid = input;
    invalid["VARS_RUNNER_ARM64"] = json!("[]");
    invalid["INPUT_MULTI_ARCH"] = json!("false");
    assert!(docker_resolve(&invalid).is_err());
}

#[test]
fn exact_digest_and_architecture_count_are_required_before_artifact_publication() {
    let digest = format!("sha256:{}", "a".repeat(64));
    assert_eq!(digest_filename(&digest).unwrap(), "a".repeat(64));
    assert!(digest_filename("sha256:../outside").is_err());
    assert!(digest_filename(&format!("sha256:{}", "A".repeat(64))).is_err());
    assert!(digest_filename("not-an-assessed-digest").is_err());
    assert!(verify_digest_names(&["a".repeat(64)], 2).is_err());
    verify_digest_names(&["a".repeat(64), "b".repeat(64)], 2).unwrap();
    assert!(verify_digest_names(&["a".repeat(64), "unexpected".into()], 2).is_err());
}

fn pages() -> Value {
    json!({
        "PROJECT_NAME":"small-site","PUBLIC_DIR":".","DEPLOY_DIR":"dist",
        "DEPLOYMENT_ENVIRONMENT":"","WORKING_DIRECTORY":"","BRANCH":"",
        "DEPLOY_OVERRIDE":"","WRANGLER_VERSION":"","SITE_URL":"",
        "GENERATE_SITEMAP":"false","GENERATE_ROBOTS":"false",
        "GENERATE_SECURITY_TXT":"false","GENERATE_MANIFEST":"false",
        "GENERATE_HEADERS":"false","DEPLOY_ARTIFACT_NAME":"",
        "PREBUILD_COMMAND":"","COPY_FILES":"","COPY_DIRS":""
    })
}

#[test]
fn pages_preflight_checks_generator_and_artifact_decisions_without_executing_hooks() {
    pages_preflight(&pages(), "offline-fixture-token").unwrap();
    let mut input = pages();
    input["GENERATE_MANIFEST"] = json!("true");
    input["MANIFEST_NAME"] = json!("Site");
    input["MANIFEST_THEME_COLOR"] = json!("#12");
    assert!(pages_preflight(&input, "offline-fixture-token").is_err());
    input["MANIFEST_THEME_COLOR"] = json!("#112233");
    pages_preflight(&input, "offline-fixture-token").unwrap();
    input["DEPLOY_ARTIFACT_NAME"] = json!("reviewed-site");
    input["PREBUILD_COMMAND"] = json!("npm run build");
    assert!(pages_preflight(&input, "offline-fixture-token").is_err());
    input = pages();
    input["GENERATE_SECURITY_TXT"] = json!("true");
    assert!(pages_preflight(&input, "offline-fixture-token").is_err());
    input["SITE_URL"] = json!("https://example.invalid");
    input["SECURITY_CONTACT"] = json!("security@example.invalid");
    pages_preflight(&input, "offline-fixture-token").unwrap();
}

struct FakeHttp {
    replies: RefCell<Vec<HttpResponse>>,
    calls: RefCell<Vec<(String, String, Option<Value>)>>,
}

impl JsonHttp for FakeHttp {
    fn request(&self, method: &str, path: &str, payload: Option<&Value>) -> Result<HttpResponse> {
        self.calls
            .borrow_mut()
            .push((method.into(), path.into(), payload.cloned()));
        Ok(self.replies.borrow_mut().remove(0))
    }
}

fn response(status: u16, body: Value) -> HttpResponse {
    HttpResponse { status, body }
}

#[test]
fn account_resolution_never_selects_an_ambiguous_or_malformed_account() {
    let http = FakeHttp {
        replies: RefCell::new(vec![response(
            200,
            json!({"success":true,"result":[{"id":"a".repeat(32)}]}),
        )]),
        calls: RefCell::new(vec![]),
    };
    assert_eq!(pages_account(&http).unwrap(), "a".repeat(32));
    for body in [
        json!({"success":true,"result":[]}),
        json!({"success":true,"result":[{"id":"a".repeat(32)},{"id":"b".repeat(32)}]}),
        json!({"success":true,"result":[{"id":"not-an-account"}]}),
        json!({"success":false,"result":[{"id":"a".repeat(32)}]}),
    ] {
        let http = FakeHttp {
            replies: RefCell::new(vec![response(200, body)]),
            calls: RefCell::new(vec![]),
        };
        assert!(pages_account(&http).is_err());
    }
}

fn binding_input() -> AiBindingInput {
    AiBindingInput {
        account: "a".repeat(32),
        project: "small-site".into(),
        branch: "main".into(),
        ref_name: "unused".into(),
        requested: r#"["AI","AI","SECOND"]"#.into(),
    }
}

#[test]
fn ai_binding_reconcile_is_additive_and_requires_a_verified_mutation_acknowledgment() {
    let applied = json!({"AI":{"existing":"preserve"},"SECOND":{}});
    let http = FakeHttp {
        replies: RefCell::new(vec![
            response(
                200,
                json!({"success":true,"result":{"production_branch":"main","deployment_configs":{"production":{"ai_bindings":{"AI":{"existing":"preserve"}}}}}}),
            ),
            response(
                200,
                json!({"success":true,"result":{"deployment_configs":{"production":{"ai_bindings":applied}}}}),
            ),
        ]),
        calls: RefCell::new(vec![]),
    };
    let result = pages_ai_bindings(&http, &binding_input()).unwrap();
    assert!(result.changed);
    assert_eq!(result.bindings, ["AI", "SECOND"]);
    assert_eq!(http.calls.borrow()[1].0, "PATCH");
    assert_eq!(
        http.calls.borrow()[1].2.as_ref().unwrap()["deployment_configs"]["production"]["ai_bindings"]
            ["AI"]["existing"],
        "preserve"
    );
    let http = FakeHttp {
        replies: RefCell::new(vec![
            response(
                200,
                json!({"success":true,"result":{"production_branch":"main"}}),
            ),
            response(200, json!({"success":true})),
        ]),
        calls: RefCell::new(vec![]),
    };
    assert!(pages_ai_bindings(&http, &binding_input()).is_err());
    assert_eq!(
        http.calls
            .borrow()
            .iter()
            .filter(|call| call.0 == "PATCH")
            .count(),
        1
    );
    let http = FakeHttp {
        replies: RefCell::new(vec![response(404, json!({}))]),
        calls: RefCell::new(vec![]),
    };
    let skipped = pages_ai_bindings(&http, &binding_input()).unwrap();
    assert!(skipped.skipped);
    assert!(!skipped.changed);
    assert_eq!(http.calls.borrow().len(), 1);
    let http = FakeHttp {
        replies: RefCell::new(vec![response(
            200,
            json!({
                "success":true,"result":{"production_branch":"main",
                "deployment_configs":{"production":{"ai_bindings":{"AI":{},"SECOND":{}}}}}
            }),
        )]),
        calls: RefCell::new(vec![]),
    };
    let unchanged = pages_ai_bindings(&http, &binding_input()).unwrap();
    assert!(!unchanged.changed);
    assert!(!unchanged.skipped);
    assert_eq!(http.calls.borrow().len(), 1);
}

#[test]
fn purge_admission_requires_actual_deploy_success_and_an_assessed_zone_source() {
    assert_eq!(
        pages_purge_gate("false", "success", "true", "a", "https://example.invalid"),
        (false, "deploy-skipped")
    );
    assert_eq!(
        pages_purge_gate("true", "failure", "true", "a", ""),
        (false, "deploy-failure")
    );
    assert_eq!(
        pages_purge_gate("true", "success", "false", "a", ""),
        (false, "opt-out")
    );
    assert_eq!(
        pages_purge_gate("true", "success", "true", " ", ""),
        (false, "no-zone-source")
    );
    assert_eq!(
        pages_purge_gate("true", "success", "true", "", "https://example.invalid"),
        (true, "autoresolve-from-site-url")
    );
}

#[test]
fn delivery_reports_do_not_turn_intent_or_missing_measurements_into_success() {
    let report = pages_summary(&json!({
        "PROJECT_NAME":"small-site","DEPLOYED":"true","DEPLOY_OUTCOME":"failure",
        "DEPLOY_DIR":"dist","SITE_URL":"https://example.invalid"
    }));
    assert!(report.contains("Deployment intent"));
    assert!(report.contains("failure"));
    let report = docker_build_summary(&json!({
        "ARCH":"amd64","PLATFORM":"linux/amd64","IMAGE_REF":"docker.io/company/receiver",
        "PUSH":"false","BUILD_STATUS":"failure","IMAGE_SIZE_HUMAN":"Not Assessed"
    }));
    assert!(report.contains("Not Assessed"));
    assert!(report.contains("validation-only"));
    assert!(!report.contains("0 B"));
}
