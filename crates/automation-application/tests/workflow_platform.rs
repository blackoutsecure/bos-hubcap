use automation_application::{Result, workflow_platform::*};
use automation_domain::PolicyError;
use serde_json::{Value, json};

fn fleet_input(targets: Value) -> FleetPlanInput {
    FleetPlanInput {
        targets: targets.to_string(),
        target_filter: String::new(),
        block_name: "receiver".into(),
        block_version: "1.2.3".into(),
        block_type: "sw.application".into(),
        assets_repository_url: "https://example.invalid/repository".into(),
        balena_yml_path: "./balena.yml".into(),
    }
}

fn target(name: &str) -> Value {
    json!({
        "name": name, "fleet": "company/receivers", "default_device_type": "raspberrypi4-64",
        "supported_device_types": " raspberrypi4-64, ,generic-aarch64 "
    })
}

#[test]
fn block_preflight_and_manifest_sync_preserve_the_guarded_contract() {
    let input = BlockInput {
        block_name: "receiver.block".into(),
        namespace: "company".into(),
        version_source: "auto".into(),
        version: String::new(),
    };
    block_preflight(&input, "offline-fixture-token").unwrap();
    assert!(block_preflight(&input, "token\nextra").is_err());
    assert!(
        block_preflight(
            &BlockInput {
                block_name: "Invalid-Block".into(),
                ..input
            },
            "offline-fixture-token",
        )
        .is_err()
    );
    let original = "name: receiver\nversion: 1.0.0\ndata:\n  version: nested\n";
    assert_eq!(
        sync_balena_text(original, "1.2.3+build").unwrap(),
        "name: receiver\nversion: 1.2.3+build\ndata:\n  version: nested\n"
    );
    assert!(sync_balena_text("name: missing\n", "1.2.3").is_err());
    assert!(sync_balena_text("version: a\nversion: b\n", "1.2.3").is_err());
    assert!(sync_balena_text(original, "1.2.3\nother: value").is_err());
    assert!(validate_balena_sync_path("../balena.yml").is_err());
    assert!(validate_balena_sync_path("directory..name/balena.yml").is_err());
    assert_eq!(
        block_release("true", "1.2.3", "2026-11-10", "receiver", "company").unwrap()["fleet"],
        "company/receiver"
    );
    assert!(block_release("unknown", "1.2.3", "", "receiver", "company").is_err());
}

#[test]
fn failed_or_unassessed_publication_is_not_reported_as_a_successful_build() {
    let report = block_publication_summary(
        &json!({
            "BLOCK_NAME":"receiver", "FLEET":"company/receivers", "VERSION":"1.2.3",
            "CACHE_HIT":"false", "JOB_STATUS":"failure", "RELEASE_ID":"", "BALENA_YML_PATH":"balena.yml"
        }),
        false,
    );
    assert!(report.contains("Not Assessed"));
    assert!(!report.contains("no (built and pushed)"));
    assert!(report.contains("not produced"));
    assert!(report.contains("https://dashboard.balena-cloud.com/fleets/company/receivers"));
}

#[test]
fn fleet_matrix_normalizes_in_order_and_rejects_unknown_or_ambiguous_targets() {
    let mut input = fleet_input(json!([target(" second "), target("first")]));
    input.target_filter = "first,second".into();
    let planned = fleet_plan(&input, "offline-fixture-token").unwrap();
    assert_eq!(planned["selected"], json!(["second", "first"]));
    assert_eq!(
        planned["matrix"]["include"][0]["supported_device_types"],
        "raspberrypi4-64,generic-aarch64"
    );
    assert_eq!(planned["matrix"]["include"][0]["labels"], "");
    input.target_filter = "missing".into();
    assert!(fleet_plan(&input, "offline-fixture-token").is_err());
    input.target_filter = ",".into();
    assert!(fleet_plan(&input, "offline-fixture-token").is_err());
    assert!(
        fleet_plan(
            &fleet_input(json!([target("same"), target(" same ")])),
            "offline-fixture-token"
        )
        .is_err()
    );
    let mut invalid = target("one");
    invalid["supported_device_types"] = json!("generic-aarch64");
    assert!(fleet_plan(&fleet_input(json!([invalid])), "offline-fixture-token").is_err());
    let mut invalid = target("one");
    invalid["unexpected"] = json!("not accepted");
    assert!(fleet_plan(&fleet_input(json!([invalid])), "offline-fixture-token").is_err());
}

#[test]
fn fleet_templates_keep_nonempty_overrides_and_one_pass_replacement() {
    let mut input = FleetTemplateInput {
        name: "{{ unknown }}".into(),
        fleet: "company/receivers".into(),
        labels: "edge".into(),
        default_device_type: "raspberrypi4-64".into(),
        supported_device_types: "raspberrypi4-64,generic-aarch64".into(),
        description: String::new(),
        post_provisioning: "explicit\nEOF_attempt\n".into(),
        description_template: "{{ name }} {{ fleet }}".into(),
        post_provisioning_template: "{{ not_known }}".into(),
    };
    let result = fleet_templates(&input).unwrap();
    assert_eq!(result["description"], "{{ unknown }} company/receivers");
    assert_eq!(result["post_provisioning"], "explicit\nEOF_attempt\n");
    input.description_template = "{{ not_known }}".into();
    assert!(fleet_templates(&input).is_err());
    input.description = " ".into();
    assert_eq!(fleet_templates(&input).unwrap()["description"], " ");
    input.description.clear();
    input.description_template = "{{ bad key }}".into();
    assert_eq!(
        fleet_templates(&input).unwrap()["description"],
        "{{ bad key }}"
    );
    input.description_template = "{{ bad-key }}".into();
    assert!(fleet_templates(&input).is_err());
}

const MAKEFILE: &str = "include $(TOPDIR)/rules.mk\nPKG_VERSION:=1.0.0\nPKG_RELEASE:=4\nPKG_HASH:=old\nPKG_MAINTAINER:=Original Maintainer\n";

fn config() -> OpenWrtConfig {
    OpenWrtConfig {
        upstream_owner: "openwrt".into(),
        upstream_repo: "packages".into(),
        upstream_branch: "master".into(),
        fork_owner: "bot-fork".into(),
        fork_repo: "packages".into(),
        package_path: OPENWRT_PACKAGE_PATH.into(),
    }
}

fn request() -> OpenWrtRequest {
    OpenWrtRequest {
        input_version: "v1.2.3".into(),
        dispatch_version: String::new(),
        source_repository: "blackoutsecure/bos-automation-hub".into(),
    }
}

#[test]
fn openwrt_resolution_and_editing_preserve_only_the_fixed_package_fields() {
    let releases = vec![
        UpstreamRelease {
            draft: false,
            prerelease: false,
            tag_name: "v2.0.0-rc1".into(),
            published_at: Some("2026-11-10T12:00:00Z".into()),
        },
        UpstreamRelease {
            draft: false,
            prerelease: false,
            tag_name: "v1.2.3".into(),
            published_at: Some("2026-11-09T12:00:00Z".into()),
        },
    ];
    assert_eq!(
        resolve_openwrt_version("", "", &releases).unwrap().version,
        "1.2.3"
    );
    assert_eq!(
        resolve_openwrt_version("v3.0", "v4.0", &[])
            .unwrap()
            .version,
        "3.0"
    );
    assert!(resolve_openwrt_version("main", "", &[]).is_err());
    assert!(resolve_openwrt_version("v1.0\nextra", "", &[]).is_err());
    let hash = "a".repeat(64);
    let changed = rewrite_openwrt_makefile(MAKEFILE, "1.2.3", &hash).unwrap();
    assert!(changed.contains("PKG_VERSION:=1.2.3\nPKG_RELEASE:=1\n"));
    assert!(changed.contains("PKG_MAINTAINER:=Original Maintainer\n"));
    assert!(changed.starts_with("include $(TOPDIR)/rules.mk\n"));
    assert!(rewrite_openwrt_makefile("PKG_VERSION:=a\n", "1.2.3", &hash).is_err());
    assert!(rewrite_openwrt_makefile(MAKEFILE, "1.2.3", "bad").is_err());
    let mut bad = config();
    bad.package_path = "other/Makefile".into();
    assert!(
        openwrt_preflight(&bad, "offline-fixture-token", &request().source_repository).is_err()
    );
    bad = config();
    bad.fork_owner = bad.upstream_owner.clone();
    assert!(
        openwrt_preflight(&bad, "offline-fixture-token", &request().source_repository).is_err()
    );
}

struct FakeOpenWrt {
    calls: Vec<&'static str>,
    current: String,
    existing: Option<String>,
    fail_proposal: bool,
}

impl OpenWrtPort for FakeOpenWrt {
    fn releases(&mut self) -> Result<Vec<UpstreamRelease>> {
        self.calls.push("releases");
        Ok(vec![])
    }
    fn current_makefile(&mut self, _: &OpenWrtConfig) -> Result<String> {
        self.calls.push("current");
        Ok(self.current.clone())
    }
    fn release_hash(&mut self, _: &str) -> Result<String> {
        self.calls.push("hash");
        Ok("a".repeat(64))
    }
    fn existing_pr(&mut self, _: &OpenWrtConfig, _: &str) -> Result<Option<String>> {
        self.calls.push("existing");
        Ok(self.existing.clone())
    }
    fn propose(&mut self, _: &OpenWrtConfig, _: &OpenWrtProgress) -> Result<String> {
        self.calls.push("propose");
        if self.fail_proposal {
            Err(PolicyError(
                "Proposal outcome is unknown; inspect before retry".into(),
            ))
        } else {
            Ok("https://github.com/openwrt/packages/pull/42".into())
        }
    }
}

fn fake() -> FakeOpenWrt {
    FakeOpenWrt {
        calls: vec![],
        current: MAKEFILE.into(),
        existing: None,
        fail_proposal: false,
    }
}

#[test]
fn openwrt_noop_existing_and_unknown_paths_never_repeat_a_mutation() {
    let mut port = fake();
    let mut progress = OpenWrtProgress::default();
    run_openwrt(
        &config(),
        &request(),
        "offline-fixture-token",
        &mut port,
        &mut progress,
    )
    .unwrap();
    assert_eq!(port.calls, ["current", "hash", "existing", "propose"]);
    assert_eq!(
        progress.pr_url.as_deref(),
        Some("https://github.com/openwrt/packages/pull/42")
    );
    let mut port = fake();
    port.current = MAKEFILE.replace("1.0.0", "1.2.3");
    run_openwrt(
        &config(),
        &request(),
        "offline-fixture-token",
        &mut port,
        &mut OpenWrtProgress::default(),
    )
    .unwrap();
    assert_eq!(port.calls, ["current"]);
    let mut port = fake();
    port.existing = Some("https://github.com/openwrt/packages/pull/9".into());
    run_openwrt(
        &config(),
        &request(),
        "offline-fixture-token",
        &mut port,
        &mut OpenWrtProgress::default(),
    )
    .unwrap();
    assert_eq!(port.calls, ["current", "hash", "existing"]);
    let mut port = fake();
    port.fail_proposal = true;
    assert!(
        run_openwrt(
            &config(),
            &request(),
            "offline-fixture-token",
            &mut port,
            &mut OpenWrtProgress::default()
        )
        .is_err()
    );
    assert_eq!(
        port.calls.iter().filter(|call| **call == "propose").count(),
        1
    );
    let mut port = fake();
    assert!(
        run_openwrt(
            &config(),
            &request(),
            "",
            &mut port,
            &mut OpenWrtProgress::default()
        )
        .is_err()
    );
    assert!(port.calls.is_empty());
}
