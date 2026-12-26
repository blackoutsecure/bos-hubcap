//! Safe-Rust YAML boundary. No libyaml, object construction, includes or
//! environment/property expansion. Error snippets never expose source values.
use serde_json::Value;

pub const MAX_BYTES: usize = 256 * 1024;
pub fn parse(input: &str) -> crate::error::Result<Value> {
    if input.len() > MAX_BYTES {
        crate::error::bail!("YAML input exceeds the byte budget");
    }
    let options = serde_saphyr::options! {
        duplicate_keys:serde_saphyr::DuplicateKeyPolicy::Error,
        merge_keys:serde_saphyr::MergeKeyPolicy::Merge,
        reject_unsupported_tags:true,
        reject_tagged_field_names:true,
        with_snippet:false,
        budget:serde_saphyr::budget!{
            max_documents:1,
            max_depth:32,
            flow_nesting_limit:32,
            max_nodes:10_000,
            max_events:50_000,
            max_total_scalar_bytes:MAX_BYTES,
            max_aliases:128,
            max_anchors:128,
            max_recorded_anchor_events:2_048,
            max_recorded_anchor_bytes:MAX_BYTES,
        },
    };
    serde_saphyr::from_str_with_options(input, options).map_err(|_| {
        crate::error::message!(
            "YAML is invalid, duplicate, tagged or exceeds its structural/alias budget"
        )
    })
}
pub fn emit(document: &Value) -> crate::error::Result<String> {
    let output = serde_saphyr::to_string(document)
        .map_err(|_| crate::error::message!("Cannot safely serialize YAML document"))?;
    if output.len() > MAX_BYTES {
        crate::error::bail!("Generated YAML exceeds the byte budget");
    }
    if parse(&output)? != *document {
        crate::error::bail!("YAML serialization changed scalar types or document values");
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn generated_manifest_strings_types_order_and_escapes_round_trip() {
        let document = json!({"name":"yes","description":"on","post-provisioning":"line1\nline2: \"quoted\" Ω",
            "version":"01.20","type":"sw.block","data":{"defaultDeviceType":"genericx86-64-ext",
            "supportedDeviceTypes":["no","null","1","*not-an-alias","&not-an-anchor"]}});
        let output = emit(&document).unwrap();
        assert_eq!(parse(&output).unwrap(), document);
        assert!(output.find("name:").unwrap() < output.find("version:").unwrap());
        assert!(output.find("version:").unwrap() < output.find("data:").unwrap());
    }
    #[test]
    fn duplicates_invalid_aliases_tags_and_multiple_documents_fail_closed() {
        for yaml in [
            "name: first\nname: second\n",
            "nested:\n  x: first\n  x: second\n",
            "value: *missing\n",
            "value: !include /etc/passwd\n",
            "---\na: 1\n---\nb: 2\n",
        ] {
            assert!(parse(yaml).is_err());
        }
    }
    #[test]
    fn ordinary_alias_and_merge_semantics_are_retained_with_explicit_override() {
        let parsed =
            parse("base: &base {a: 1, b: two}\ncopy: *base\nmerged: {<<: *base, b: override}\n")
                .unwrap();
        assert_eq!(parsed["copy"], json!({"a":1,"b":"two"}));
        assert_eq!(parsed["merged"], json!({"a":1,"b":"override"}));
    }
    #[test]
    fn bytes_depth_and_alias_replay_are_bounded_without_echoing_input() {
        assert!(parse(&"x".repeat(MAX_BYTES + 1)).is_err());
        let deep = format!("{}0{}", "[".repeat(40), "]".repeat(40));
        assert!(parse(&deep).is_err());
        let aliases = format!(
            "base: &base synthetic-private-marker\nvalues: [{}]\n",
            vec!["*base"; 129].join(",")
        );
        let error = parse(&aliases).unwrap_err().to_string();
        assert!(!error.contains("synthetic-private-marker"));
    }
}
