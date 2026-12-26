use automation_application::{HttpResponse, JsonHttp, Result, provider_release as policy};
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
    fn request(&self, method: &str, path: &str, payload: Option<&Value>) -> Result<HttpResponse> {
        let (m, p, status, body) = self
            .0
            .borrow_mut()
            .pop_front()
            .expect("Unexpected provider operation");
        assert_eq!((method, path), (m, p));
        if method == "POST" {
            assert_eq!(payload.unwrap(), &json!({"purge_everything":true}));
        }
        Ok(HttpResponse { status, body })
    }
}
#[test]
fn cf_identifier_precedence_does_not_fall_back_after_whitespace_preferred() {
    let id = "a".repeat(32);
    assert_eq!(policy::cloudflare_id("", &id, "zone").unwrap(), id);
    assert!(policy::cloudflare_id(" ", &id, "zone").is_err());
    assert_eq!(
        policy::cloudflare_id(&format!(" {} \n", id), "", "account").unwrap(),
        id
    );
    assert!(policy::cloudflare_id(&"A".repeat(32), "", "zone").is_err());
    assert!(policy::cloudflare_id(&id, "", "bad kind").is_err());
}
#[test]
fn project_success_and_all_error_statuses_do_not_create_a_project() {
    let api = Fake::new(vec![(
        "GET",
        "/client/v4/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/pages/projects/site",
        200,
        json!({"success":true,"result":{"production_branch":" main "}}),
    )]);
    assert_eq!(
        policy::project_exists(&api, &"a".repeat(32), "site").unwrap(),
        "main"
    );
    api.done();
    for status in [401, 403, 404, 429, 500] {
        let api = Fake::new(vec![(
            "GET",
            "/client/v4/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/pages/projects/site",
            status,
            json!({"success":false,"errors":[{"message":"synthetic-private-value"}]}),
        )]);
        let error = policy::project_exists(&api, &"a".repeat(32), "site")
            .unwrap_err()
            .to_string();
        assert!(!error.contains("synthetic-private-value"));
        api.done();
    }
}
#[test]
fn zone_suffix_lookup_is_ordered_and_failure_outputs_preserve_http_status() {
    let api = Fake::new(vec![
        (
            "GET",
            "/client/v4/user/tokens/verify",
            200,
            json!({"success":true,"result":{"status":"active"}}),
        ),
        (
            "GET",
            "/client/v4/zones?name=openwrt.example.com&status=active",
            200,
            json!({"success":true,"result":[]}),
        ),
        (
            "GET",
            "/client/v4/zones?name=example.com&status=active",
            200,
            json!({"success":true,"result":[{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","name":"example.com"}]}),
        ),
        (
            "POST",
            "/client/v4/zones/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/purge_cache",
            403,
            json!({"success":false}),
        ),
    ]);
    let result = policy::purge(&api, "", "", "https://www.openwrt.example.com:443/path").unwrap();
    assert!(!result.purged);
    assert_eq!(result.http_code, 403);
    assert_eq!(result.zone_id, "b".repeat(32));
    api.done();
}
#[test]
fn inactive_or_unknown_token_never_reaches_a_purge() {
    for status in ["expired", "disabled", "unknown", ""] {
        let api = Fake::new(vec![(
            "GET",
            "/client/v4/user/tokens/verify",
            200,
            json!({"success":true,"result":{"status":status}}),
        )]);
        assert!(policy::purge(&api, &"a".repeat(32), "", "").is_err());
        api.done();
    }
}
#[test]
fn dockerhub_rendering_preserves_marker_section_and_sha_footer_contract() {
    let link = "https://github.com/org/repo/blob/abc/README.md";
    let result = policy::dockerhub_readme("short", link).unwrap();
    assert_eq!(result.body, "short");
    assert!(!result.trimmed);
    let result = policy::dockerhub_readme(
        "# Header\ntext\nprefix <!-- DOCKERHUB_DESCRIPTION_END --> suffix\nnot uploaded",
        link,
    )
    .unwrap();
    assert!(result.trimmed);
    assert_eq!(result.reason, "marker");
    assert!(result.body.starts_with("# Header\ntext\n"));
    assert!(!result.body.contains("not uploaded"));
    assert!(result.body.contains(link));
    let late = format!("{}\n<!-- DOCKERHUB_DESCRIPTION_END -->", "x".repeat(25_000));
    assert!(policy::dockerhub_readme(&late, link).is_err());
    let large = format!(
        "# Header\n{}\n## Last section\n{}",
        "x".repeat(24_000),
        "y".repeat(2_000)
    );
    let result = policy::dockerhub_readme(&large, link).unwrap();
    assert_eq!(result.reason, "auto-section");
    assert!(!result.body.contains("## Last section"));
    assert!(result.body.len() <= 25_000);
    assert_eq!(
        policy::short_description(&"Ω".repeat(101)).chars().count(),
        100
    );
}
