use automation_application::{Result, setup::Profile};
use automation_domain::PolicyError;
use automation_infrastructure::{
    org_setup::OrgSetup,
    setup_server::{self, SetupState},
};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

struct FakeOperator {
    configured: AtomicUsize,
    reruns: AtomicUsize,
}
impl OrgSetup for FakeOperator {
    fn status(&self, org: &str, _: &str, profile: Profile) -> Result<Value> {
        if org == "nonowner" {
            return Err(PolicyError(
                "The active gh account is not an active organization owner.".into(),
            ));
        }
        let configured = self.configured.load(Ordering::SeqCst) > 0;
        Ok(
            json!({"variable_set":configured,"secret_set":configured,"configured_app_id":if configured{Some(12345)}else{None},
            "app_slug":if configured{Some("fixture-app")}else{None},"installed":if configured{json!(true)}else{Value::Null},
            "repository_selection":if configured{Some("all")}else{None},"installation_id":if configured{Some(456)}else{None},
            "permissions":if configured{profile.permissions()}else{json!({})},"required_permissions":profile.permissions(),
            "repository_scope_satisfied":configured,"healthy":configured}),
        )
    }
    fn configure(&self, org: &str, id: &str, key: &str, _: Profile) -> Result<()> {
        if org != "fixture" || id != "12345" || !key.contains("fixture-memory-only") {
            return Err(PolicyError("Fixture configure denied.".into()));
        }
        self.configured.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn rerun(&self, org: &str, repo: &str, run: &str) -> Result<()> {
        assert_eq!((org, repo, run), ("fixture", "fixture/repository", "123"));
        self.reruns.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
async fn server() -> (
    String,
    Arc<SetupState>,
    Arc<FakeOperator>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let fake = Arc::new(FakeOperator {
        configured: AtomicUsize::new(0),
        reruns: AtomicUsize::new(0),
    });
    let state = Arc::new(
        SetupState::new(
            "fixture".into(),
            "fixture/repository".into(),
            "123".into(),
            Profile::Gatewall,
            origin.clone(),
            fake.clone(),
        )
        .unwrap(),
    );
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/dx/org-app-setup/release/web/public");
    let router = setup_server::router(state.clone(), root);
    let handle = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (origin, state, fake, handle)
}
#[tokio::test]
async fn real_http_origin_host_duplicate_size_and_consent_admission() {
    let (origin, state, fake, handle) = server().await;
    let client = reqwest::Client::new();
    let request = |body: &str| {
        client
            .post(format!("{origin}/api/status"))
            .header("Origin", &origin)
            .header("X-Setup-Token", &state.token)
            .header("Content-Type", "application/json")
            .body(body.to_owned())
    };
    let wrong = client
        .post(format!("{origin}/api/status"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 400);
    assert_eq!(
        request(r#"{"organization":"fixture","organization":"nonowner"}"#)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(request("[]").send().await.unwrap().status(), 400);
    assert_eq!(
        request(&"a".repeat(setup_server::MAX_BODY + 1))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        client
            .get(format!("{origin}/setup-config"))
            .header("Host", "evil.invalid")
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    let status = request(r#"{"organization":"fixture"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(status.status(), 200);
    assert_eq!(status.headers()["cache-control"], "no-store");
    let value: Value = status.json().await.unwrap();
    assert!(value["installed"].is_null());
    assert_eq!(value["healthy"], false);
    let rerun = client
        .post(format!("{origin}/api/rerun"))
        .header("Origin", &origin)
        .header("X-Setup-Token", &state.token)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(rerun.status(), 400);
    assert_eq!(fake.reruns.load(Ordering::SeqCst), 0);
    let missing_consent=client.post(format!("{origin}/api/configure")).header("Origin",&origin).header("X-Setup-Token",&state.token)
        .json(&json!({"organization":"fixture","app_id":12345,"pem":"-----BEGIN RSA PRIVATE KEY-----\nfixture-memory-only\n-----END RSA PRIVATE KEY-----"})).send().await.unwrap();
    assert_eq!(missing_consent.status(), 400);
    assert_eq!(fake.configured.load(Ordering::SeqCst), 0);
    let configure=client.post(format!("{origin}/api/configure")).header("Origin",&origin).header("X-Setup-Token",&state.token)
        .json(&json!({"organization":"fixture","app_id":12345,"pem":"-----BEGIN RSA PRIVATE KEY-----\nfixture-memory-only\n-----END RSA PRIVATE KEY-----","consent":false})).send().await.unwrap();
    assert_eq!(configure.status(), 400);
    assert_eq!(fake.configured.load(Ordering::SeqCst), 0);
    handle.abort();
    let _ = handle.await;
}
#[tokio::test]
async fn browser_owner_consent_memory_key_status_and_bound_rerun() {
    // Missing browser dependencies are a real failed test, not a skipped gate.
    let (origin, _state, fake, handle) = server().await;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let result = tokio::task::spawn_blocking(move || {
        std::process::Command::new("node")
            .arg(root.join("scripts/test_org_setup_browser.cjs"))
            .arg(origin)
            .current_dir(root)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    handle.abort();
    let _ = handle.await;
    assert!(
        result.status.success(),
        "Browser fixture failed:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    println!("{}", String::from_utf8_lossy(&result.stdout));
    assert_eq!(fake.configured.load(Ordering::SeqCst), 1);
    assert_eq!(fake.reruns.load(Ordering::SeqCst), 1);
}
