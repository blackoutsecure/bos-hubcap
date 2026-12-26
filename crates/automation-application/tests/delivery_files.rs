use automation_application::delivery_files as policy;
use serde_json::json;
#[test]
fn docker_arguments_preserve_order_and_caller_duplicate_keys() {
    assert_eq!(policy::build_args(&json!({"VERSION_BUILD_ARG":"VERSION","IMAGE_VERSION":"1","BUILD_DATE":"today","VCS_REF":"sha","VCS_URL":"https://example.invalid","USER_BUILD_ARGS":"VERSION=override\nX=2"})).unwrap(),
        "VERSION=1\nBUILD_DATE=today\nVCS_REF=sha\nVCS_URL=https://example.invalid\nVERSION=override\nX=2");
    for input in [
        json!({"INJECT_OCI":"yes"}),
        json!({"INJECT_OCI":"false","VERSION_BUILD_ARG":"1BAD"}),
        json!({"INJECT_OCI":"true"}),
    ] {
        assert!(policy::build_args(&input).is_err());
    }
}
#[test]
fn pages_command_has_literal_argv_not_shell_quoting() {
    let command=policy::pages_command(&json!({"DEPLOY_DIR":"./dist","PROJECT_NAME":"site","EXTRA_ARGS":"--foo 'literal'\n--bar=1"})).unwrap();
    assert_eq!(
        command,
        "pages deploy ./dist --project-name site --foo 'literal' --bar=1"
    );
    for input in [
        json!({"DEPLOY_DIR":"../dist","PROJECT_NAME":"site"}),
        json!({"DEPLOY_DIR":"dist path","PROJECT_NAME":"site"}),
        json!({"DEPLOY_DIR":"dist","PROJECT_NAME":"BAD"}),
        json!({"DEPLOY_DIR":"dist","PROJECT_NAME":"site","COMMIT_MESSAGE":"two words"}),
    ] {
        assert!(policy::pages_command(&input).is_err());
    }
}
#[test]
fn balena_waterfall_is_explicit_sniff_arch_platform_and_default_is_member() {
    let base = json!({"OUT_PATH":"balena.yml","BLOCK_NAME":"Test","BLOCK_VERSION":"1","EMIT_ASSETS":"false","SUPPORTED_DEVICE_TYPES":"specific,specific","ARCHITECTURES":"bad","SNIFFED_PLATFORMS":"windows/amd64"});
    let doc = policy::balena(&base).unwrap();
    assert_eq!(doc["data"]["supportedDeviceTypes"], json!(["specific"]));
    assert!(doc.get("assets").is_none());
    let mut input = base;
    input["SUPPORTED_DEVICE_TYPES"] = json!("");
    input["SNIFFED_PLATFORMS"] = json!("linux/arm64,linux/amd64");
    assert_eq!(
        policy::balena(&input).unwrap()["data"]["defaultDeviceType"],
        "raspberrypi4-64"
    );
    input["DEFAULT_DEVICE_TYPE"] = json!("not-listed");
    assert!(policy::balena(&input).is_err());
    input["DEFAULT_DEVICE_TYPE"] = json!("");
    input["SNIFFED_PLATFORMS"] = json!("");
    assert!(policy::balena(&input).is_err());
}
#[test]
fn sniff_platforms_preserves_linux_variant_and_dedupes() {
    assert_eq!(
        policy::sniff(
            &json!({"manifest":{"manifests":[{"platform":{"os":"linux","architecture":"arm","variant":"v7"}},{"platform":{"os":"windows","architecture":"amd64"}},{"platform":{"architecture":"arm","variant":"v7"}}]}})
        ),
        "linux/arm/v7"
    );
    assert_eq!(
        policy::sniff(&json!({"platform":{"architecture":"amd64"}})),
        "linux/amd64"
    );
    assert_eq!(policy::sniff(&json!({})), "");
}
#[test]
fn header_presets_are_ordered_and_bounds_checked_before_publication() {
    let(text,count)=policy::headers(&json!({"PRESETS":"cors-fonts,security,cors-fonts","HSTS_MAX_AGE":"0","PERMISSIONS_POLICY":"","GENERATE_COMMON_CONTENT_HEADERS":"false"}),&[]).unwrap();
    assert_eq!(count, 3);
    assert!(text.find("preset: cors-fonts").unwrap() < text.find("preset: security").unwrap());
    assert!(!text.contains("Strict-Transport-Security:"));
    assert!(!text.contains("Permissions-Policy:"));
    for input in [
        json!({"PRESETS":"none","GENERATE_COMMON_CONTENT_HEADERS":"false"}),
        json!({"PRESETS":"none,cache"}),
        json!({"CSP":"a\nb"}),
        json!({"PRESETS":"none","CUSTOM_RULES":"/x\n  X: ".to_owned()+&"x".repeat(2001)}),
    ] {
        assert!(policy::headers(&input, &[]).is_err());
    }
    let (_, count) = policy::headers(&json!({"PRESETS":"none"}), &["robots.txt".into()]).unwrap();
    assert_eq!(count, 1);
}
#[test]
fn redirect_defaults_cannot_silently_reorder_custom_static_after_dynamic() {
    let (text, static_count, dynamic_count) =
        policy::redirects(&json!({"SITE_URL":"https://www.example.invalid/"})).unwrap();
    assert!(text.contains("https://example.invalid/* https://www.example.invalid/:splat 301!"));
    assert_eq!((static_count, dynamic_count), (1, 1));
    assert!(
        policy::redirects(
            &json!({"SITE_URL":"https://example.invalid","CUSTOM_RULES":"/old /new 301"})
        )
        .is_err()
    );
    assert!(policy::redirects(&json!({"CANONICAL_HOST_REDIRECT":"false","SECURITY_TXT_REDIRECT":"false","CUSTOM_RULES":"one-field"})).is_err());
    let(_,a,b)=policy::redirects(&json!({"CANONICAL_HOST_REDIRECT":"false","SECURITY_TXT_REDIRECT":"false","CUSTOM_RULES":"/a /b\nhttps://old.invalid /target 302"})).unwrap();
    assert_eq!((a, b), (1, 1));
}
