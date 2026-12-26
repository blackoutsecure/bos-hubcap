use automation_application::{
    Command, CommandOutput, CommandRunner, Result, container_publication as image,
    git_publication as git, nginx_validation as nginx, scanner_admission as scout,
};
use std::{cell::RefCell, collections::VecDeque};
struct Tape(
    RefCell<VecDeque<(Vec<String>, i32, String)>>,
    RefCell<Vec<u64>>,
);
impl Tape {
    fn new(rows: Vec<(Vec<&str>, i32, &str)>) -> Self {
        Self(
            RefCell::new(
                rows.into_iter()
                    .map(|(a, c, s)| (a.into_iter().map(str::to_owned).collect(), c, s.into()))
                    .collect(),
            ),
            RefCell::default(),
        )
    }
    fn done(&self) {
        assert!(self.0.borrow().is_empty());
    }
}
impl CommandRunner for Tape {
    fn run(&self, c: &Command, _: &str) -> Result<CommandOutput> {
        let Command::Argv(args) = c else {
            panic!("No shell policy allowed")
        };
        let (expected, code, text) = self
            .0
            .borrow_mut()
            .pop_front()
            .expect("Unexpected tool call");
        assert_eq!(*args, expected);
        Ok(CommandOutput {
            success: code == 0,
            exit_code: Some(code),
            stdout: text,
            stderr: String::new(),
        })
    }
}
impl image::RetryClock for Tape {
    fn wait(&self, seconds: u64) -> Result<()> {
        self.1.borrow_mut().push(seconds);
        Ok(())
    }
}
fn git_prefix() -> Vec<(Vec<&'static str>, i32, &'static str)> {
    vec![
        (vec!["git", "config", "user.name", "bot"], 0, ""),
        (
            vec!["git", "config", "user.email", "bot@example.invalid"],
            0,
            "",
        ),
        (
            vec!["git", "--literal-pathspecs", "add", "--", "file"],
            0,
            "",
        ),
    ]
}
fn git_options() -> git::Options {
    git::options(
        "file",
        "maintenance",
        "bot",
        "bot@example.invalid",
        "3",
        "dev",
        "main",
        "false",
    )
    .unwrap()
}
#[test]
fn guarded_git_clean_dry_and_unknown_diff_never_commit() {
    let mut rows = git_prefix();
    rows.push((vec!["git", "diff", "--cached", "--quiet"], 0, ""));
    let tape = Tape::new(rows);
    let result = git::publish(&tape, &git_options()).unwrap();
    assert!(!result.committed);
    tape.done();
    let mut rows = git_prefix();
    rows.extend([
        (vec!["git", "diff", "--cached", "--quiet"], 1, ""),
        (vec!["git", "diff", "--cached", "--stat"], 0, ""),
        (vec!["git", "reset", "--quiet", "HEAD", "--", "file"], 0, ""),
    ]);
    let tape = Tape::new(rows);
    let mut o = git_options();
    o.dry_run = true;
    assert!(!git::publish(&tape, &o).unwrap().committed);
    tape.done();
    let mut rows = git_prefix();
    rows.push((vec!["git", "diff", "--cached", "--quiet"], 2, "unknown"));
    let tape = Tape::new(rows);
    assert!(git::publish(&tape, &git_options()).is_err());
    tape.done();
}
#[test]
fn guarded_git_push_retry_rebases_then_returns_refreshed_sha() {
    let first = "a".repeat(40);
    let final_sha = "b".repeat(40);
    let mut rows = git_prefix();
    rows.extend([
        (vec!["git", "diff", "--cached", "--quiet"], 1, ""),
        (vec!["git", "commit", "-m", "maintenance"], 0, ""),
        (vec!["git", "rev-parse", "HEAD"], 0, first.as_str()),
        (vec!["git", "push", "origin", "HEAD:dev"], 1, ""),
        (
            vec!["git", "pull", "--rebase", "--autostash", "origin", "dev"],
            0,
            "",
        ),
        (vec!["git", "rev-parse", "HEAD"], 0, final_sha.as_str()),
        (vec!["git", "push", "origin", "HEAD:dev"], 0, ""),
    ]);
    let tape = Tape::new(rows);
    let result = git::publish(&tape, &git_options()).unwrap();
    assert!(result.committed);
    assert_eq!(result.sha, final_sha);
    tape.done();
    for (files, branch) in [
        ("../private", "dev"),
        ("/private", "dev"),
        ("*.txt", "dev"),
        ("file", "--upload-pack=bad"),
        ("file", "refs/heads/dev"),
    ] {
        assert!(git::options(files, "msg", "bot", "email", "3", branch, "main", "false").is_err());
    }
}
#[test]
fn manifest_tag_order_input_and_metrics_are_real_descriptor_calculations() {
    let options = image::options(
        "docker.io/org/image",
        "1.2.3",
        "true",
        "latest\n# comment\ncanary\n1.2.3",
        "3",
        "15",
        "false",
        vec!["a".repeat(64), "a".repeat(64)],
    )
    .unwrap();
    assert_eq!(options.tags, ["1.2.3", "latest", "canary"]);
    assert_eq!(options.digests.len(), 2);
    assert!(
        image::options(
            "image",
            "bad tag",
            "true",
            "",
            "3",
            "15",
            "false",
            vec!["a".repeat(64)]
        )
        .is_err()
    );
    assert!(
        image::options(
            "image",
            "tag",
            "true",
            "",
            "3",
            "15",
            "false",
            vec!["A".repeat(64)]
        )
        .is_err()
    );
    assert_eq!(
        image::descriptor_bytes(
            &serde_json::json!({"config":{"size":10},"layers":[{"size":12},{"size":20}]})
        )
        .unwrap(),
        42
    );
    assert!(image::descriptor_bytes(&serde_json::json!({"layers":[{"size":-1}]})).is_err());
}
#[test]
fn manifest_publish_retries_same_sources_and_single_arch_metric_probe() {
    let hash = "a".repeat(64);
    let source = format!("image@sha256:{hash}");
    let tape = Tape::new(vec![
        (
            vec![
                "docker",
                "buildx",
                "imagetools",
                "create",
                "--tag",
                "image:tag",
                source.as_str(),
            ],
            1,
            "transient",
        ),
        (
            vec![
                "docker",
                "buildx",
                "imagetools",
                "create",
                "--tag",
                "image:tag",
                source.as_str(),
            ],
            0,
            "",
        ),
        (
            vec![
                "docker",
                "buildx",
                "imagetools",
                "inspect",
                "--raw",
                "image:tag",
            ],
            0,
            r#"{"config":{"architecture":"amd64","size":10},"layers":[{"size":12}]}"#,
        ),
        (
            vec![
                "docker",
                "buildx",
                "imagetools",
                "inspect",
                "--format",
                "{{.Manifest.Digest}}",
                "image:tag",
            ],
            1,
            "",
        ),
    ]);
    let o = image::options("image", "tag", "false", "", "3", "15", "false", vec![hash]).unwrap();
    let r = image::publish(&tape, &o).unwrap();
    assert_eq!(r.metrics.total, Some(22));
    assert_eq!(r.metrics.rows[0].0, "amd64");
    assert!(r.metrics.digest.starts_with("sha256:"));
    assert_eq!(*tape.1.borrow(), [15]);
    tape.done();
}
#[test]
fn scout_transient_enrollment_and_fail_fast_never_false_positive() {
    let tape = Tape::new(vec![
        (
            vec!["docker", "scout", "repo", "list", "--org", "org"],
            0,
            "NAME STATUS\nother enabled",
        ),
        (
            vec![
                "docker", "scout", "repo", "enable", "--org", "org", "org/repo",
            ],
            1,
            "503 Service Unavailable",
        ),
        (
            vec![
                "docker", "scout", "repo", "enable", "--org", "org", "org/repo",
            ],
            0,
            "enabled",
        ),
    ]);
    assert_eq!(scout::enroll(&tape, "org/repo", 3, 10).unwrap(), "enabled");
    assert_eq!(*tape.1.borrow(), [10]);
    tape.done();
    for failure in [
        "403 forbidden",
        "401 unauthorized",
        "404 not found",
        "opaque permanent failure",
    ] {
        let tape = Tape::new(vec![
            (
                vec!["docker", "scout", "repo", "list", "--org", "org"],
                1,
                "403",
            ),
            (
                vec![
                    "docker", "scout", "repo", "enable", "--org", "org", "org/repo",
                ],
                1,
                failure,
            ),
        ]);
        assert!(scout::enroll(&tape, "org/repo", 3, 10).is_err());
        assert!(tape.1.borrow().is_empty());
        tape.done();
    }
}
#[test]
fn scout_full_preflight_combinations_and_summary_outcome_are_not_parent_status() {
    let mut input =
        serde_json::json!({"DOCKERHUB_USERNAME":"user","DOCKERHUB_TOKEN":"synthetic-token"});
    scout::scan_preflight(&input).unwrap();
    input["COMMAND"] = serde_json::json!("compare");
    assert!(scout::scan_preflight(&input).is_err());
    input["TO_LATEST"] = serde_json::json!("true");
    assert!(scout::scan_preflight(&input).is_err());
    input["ORGANIZATION"] = serde_json::json!("org");
    scout::scan_preflight(&input).unwrap();
    input["TO"] = serde_json::json!("image");
    assert!(scout::scan_preflight(&input).is_err());
    input["TO"] = serde_json::json!("");
    input["COMMAND"] = serde_json::json!("cves, environment");
    assert!(scout::scan_preflight(&input).is_err());
    input["ENVIRONMENT"] = serde_json::json!("production");
    input["SEVERITIES"] = serde_json::json!("CRITICAL, high");
    scout::scan_preflight(&input).unwrap();
    for (key, value) in [
        ("COMMAND", "cves,exec"),
        ("COMMAND", "cves,,sbom"),
        ("SARIF_FILE", "../private"),
        ("ONLY_FIXED", "yes"),
        ("PLATFORM", "linux/arm64;evil"),
        ("REGISTRY_USERNAME", "missing-password"),
    ] {
        let mut bad = input.clone();
        bad[key] = serde_json::json!(value);
        assert!(scout::scan_preflight(&bad).is_err(), "{key}");
    }
    let summary = scout::enrollment_summary("org/repo", "", "failure");
    assert!(summary.contains("`failure`"));
    assert!(summary.contains("`unknown`"));
    assert!(!summary.contains("`success`"));
    assert!(scout::enrollment_summary("org/repo", "", "alien").contains("`unknown`"));
}
#[test]
fn nginx_selected_substitution_is_one_pass_and_literal_equals_dollars_survive() {
    let vars = nginx::variables(" # comment\nA=old\nA=$B=literal\nB=8090\n").unwrap();
    assert_eq!(
        nginx::render("listen ${B}; set $remote_addr; $A ${A} $AB", &vars),
        "listen 8090; set $remote_addr; $B=literal $B=literal $AB"
    );
    for bad in ["missing-equals", "1BAD=x", "A B=x"] {
        assert!(nginx::variables(bad).is_err());
    }
    assert!(
        nginx::paths(
            "../nginx.conf",
            "",
            "/run/nginx/http.d",
            "nginx:1.27-alpine"
        )
        .is_err()
    );
    nginx::paths(
        "root/etc/nginx/nginx.conf",
        "",
        "/run/nginx/http.d",
        "nginx:1.27-alpine",
    )
    .unwrap();
}
