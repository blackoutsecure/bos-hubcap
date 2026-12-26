//! Generic organization-App setup only. Never used by selected-repository IaC.
use crate::{
    Result,
    value::{fallback, text},
};
use automation_domain::PolicyError;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Gatekeeper,
    Gatewall,
}
pub trait OrgSetup: Send + Sync {
    fn status(&self, org: &str, slug: &str, profile: Profile) -> Result<Value>;
    fn configure(&self, org: &str, id: &str, pem: &str, profile: Profile) -> Result<()>;
    fn rerun(&self, org: &str, repo: &str, run: &str) -> Result<()>;
}
pub fn can_store(consent: bool, busy: bool) -> bool {
    consent && !busy
}
pub fn can_rerun(healthy: bool, has_bound_target: bool, sent: bool, busy: bool) -> bool {
    healthy && has_bound_target && !sent && !busy
}
impl Profile {
    pub fn name(self) -> &'static str {
        match self {
            Self::Gatekeeper => "gatekeeper",
            Self::Gatewall => "gatewall",
        }
    }
    pub fn app_name(self) -> &'static str {
        match self {
            Self::Gatekeeper => "workflow-gatekeeper",
            Self::Gatewall => "gatewall-automation",
        }
    }
    pub fn variable(self) -> &'static str {
        match self {
            Self::Gatekeeper => "GATEKEEPER_APP_ID",
            Self::Gatewall => "GATEWALL_APP_ID",
        }
    }
    pub fn secret(self) -> &'static str {
        match self {
            Self::Gatekeeper => "GATEKEEPER_APP_PRIVATE_KEY",
            Self::Gatewall => "GATEWALL_APP_PRIVATE_KEY",
        }
    }
    pub fn permissions(self) -> Value {
        match self {
            Self::Gatekeeper => json!({"members":"read"}),
            Self::Gatewall => {
                json!({"actions":"write","administration":"write","contents":"write","pull_requests":"write","secret_scanning_alerts":"read","security_events":"write","vulnerability_alerts":"read","workflows":"write"})
            }
        }
    }
}
pub fn organization(v: &Value) -> Result<String> {
    let value = fallback(v, "").trim().to_owned();
    if !Regex::new(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")
        .unwrap()
        .is_match(&value)
    {
        return Err(PolicyError(
            "Enter a valid GitHub organization login.".into(),
        ));
    }
    Ok(value)
}
pub fn run_target(repository: &str, run: &str) -> Result<()> {
    if repository.is_empty() != run.is_empty() {
        return Err(PolicyError(
            "--repository and --run-id must be supplied together.".into(),
        ));
    }
    if !repository.is_empty() && !crate::refs::repository(repository) {
        return Err(PolicyError(
            "Enter a valid repository in owner/name format.".into(),
        ));
    }
    if !run.is_empty() && !run.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PolicyError("Enter a valid numeric workflow run ID.".into()));
    }
    Ok(())
}
pub fn app_slug(value: &Value) -> Result<String> {
    let value = fallback(value, "").trim().to_owned();
    if !value.is_empty()
        && !Regex::new(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
            .unwrap()
            .is_match(&value)
    {
        return Err(PolicyError("GitHub returned an invalid App slug.".into()));
    }
    Ok(value)
}
pub fn credentials(id: &Value, key: &Value) -> Result<(String, String)> {
    let id = fallback(id, "").trim().to_owned();
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PolicyError("GitHub returned an invalid App ID.".into()));
    }
    let key = key.as_str().unwrap_or("").trim().to_owned() + "\n";
    if !key.starts_with("-----BEGIN RSA PRIVATE KEY-----")
        || !key.trim_end().ends_with("-----END RSA PRIVATE KEY-----")
    {
        return Err(PolicyError(
            "GitHub returned an invalid RSA private key.".into(),
        ));
    }
    Ok((id, key))
}
pub fn build_name(owner: &str, profile: &str, suffix: &str) -> String {
    let suffix = format!("-{suffix}");
    let limit = 34usize.saturating_sub(suffix.len());
    format!(
        "{}{}",
        format!("{owner}-{profile}")
            .chars()
            .take(limit)
            .collect::<String>()
            .trim_end_matches('-'),
        suffix
    )
}
/// Metadata projection: failure to read installations is not false or healthy.
pub fn status(
    profile: Profile,
    variable_set: bool,
    secret_set: bool,
    configured_id: Option<u64>,
    slug: &str,
    installations: Option<&Value>,
) -> Value {
    let installation = installations
        .and_then(|v| v["installations"].as_array())
        .and_then(|list| {
            list.iter().find(|i| {
                (!slug.is_empty() && i["app_slug"] == slug)
                    || (configured_id.is_some() && i["app_id"].as_u64() == configured_id)
            })
        });
    let installed = if installations.is_none() {
        Value::Null
    } else {
        json!(installation.is_some())
    };
    let selection = installation.and_then(|i| i["repository_selection"].as_str());
    let permissions = installation
        .and_then(|i| i["permissions"].as_object())
        .map(|v| Value::Object(v.clone()))
        .unwrap_or(json!({}));
    let expected = profile.permissions();
    let permission_ok = expected
        .as_object()
        .unwrap()
        .iter()
        .all(|(k, v)| permissions[k] == *v);
    let repository_ok = if profile == Profile::Gatekeeper {
        installed == true
    } else {
        selection == Some("all")
    };
    let identity_ok = configured_id.is_some_and(|id| id > 0)
        && installation.is_some_and(|i| i["app_id"].as_u64() == configured_id);
    let healthy = variable_set
        && secret_set
        && installed == true
        && permission_ok
        && repository_ok
        && identity_ok;
    json!({"variable_set":variable_set,"secret_set":secret_set,"configured_app_id":configured_id,
        "app_slug":installation.and_then(|i|i["app_slug"].as_str()).or(if slug.is_empty(){None}else{Some(slug)}),
        "installed":installed,"repository_selection":selection,"installation_id":installation.and_then(|i|i["id"].as_u64()),
        "members_permission":installation.filter(|i|i["permissions"].is_object()).map(|_|fallback(&permissions["members"],"none")),
        "permissions":permissions,"required_permissions":expected,"repository_scope_satisfied":repository_ok,"healthy":healthy})
}
pub fn owner(membership: &Value) -> Result<()> {
    if membership["role"] != "admin" || membership["state"] != "active" {
        return Err(PolicyError("The active gh account is not an active organization owner; settings cannot be configured.".into()));
    }
    Ok(())
}
pub fn inspect(request: &Value) -> Result<Value> {
    match request["operation"].as_str().unwrap_or("") {
        "profiles" => Ok(
            json!({"gatekeeper":{"variable":Profile::Gatekeeper.variable(),"secret":Profile::Gatekeeper.secret(),"name":Profile::Gatekeeper.app_name(),"permissions":Profile::Gatekeeper.permissions()},
            "gatewall":{"variable":Profile::Gatewall.variable(),"secret":Profile::Gatewall.secret(),"name":Profile::Gatewall.app_name(),"permissions":Profile::Gatewall.permissions()}}),
        ),
        "name" => Ok(json!(build_name(
            request["owner"].as_str().unwrap_or(""),
            request["profile_name"].as_str().unwrap_or(""),
            request["suffix"].as_str().unwrap_or("")
        ))),
        "organization" => Ok(json!(organization(&request["value"])?)),
        "run_target" => {
            let repo = request["repository"].as_str().unwrap_or("");
            let run = request["run_id"].as_str().unwrap_or("");
            run_target(repo, run)?;
            Ok(json!([repo, run]))
        }
        "slug" => Ok(json!(app_slug(&request["value"])?)),
        "credentials" => {
            let (id, key) = credentials(&request["app_id"], &request["pem"])?;
            Ok(json!({"app_id":id,"valid_pem":!key.is_empty()}))
        }
        "status" => Ok(status(
            serde_json::from_value(request["profile"].clone())
                .map_err(|_| PolicyError("Invalid App profile".into()))?,
            request["variable_set"] == true,
            request["secret_set"] == true,
            request["configured_app_id"].as_u64(),
            request["slug"].as_str().unwrap_or(""),
            request.get("installations").filter(|v| !v.is_null()),
        )),
        _ => Err(PolicyError(format!(
            "Unknown offline setup operation {}",
            text(&request["operation"])
        ))),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owner_unknown_installation_and_profile_scope_fail_closed() {
        assert!(owner(&json!({"role":"admin","state":"pending"})).is_err());
        let unknown = status(Profile::Gatekeeper, true, true, Some(123), "app", None);
        assert!(unknown["installed"].is_null());
        assert_eq!(unknown["healthy"], false);
        let install = json!({"installations":[{"app_id":123,"app_slug":"app","repository_selection":"selected","permissions":{"members":"read"}}]});
        assert_eq!(
            status(
                Profile::Gatekeeper,
                true,
                true,
                Some(123),
                "",
                Some(&install)
            )["healthy"],
            true
        );
        assert_eq!(
            status(Profile::Gatekeeper, true, true, None, "app", Some(&install))["healthy"],
            false
        );
        assert_eq!(
            status(
                Profile::Gatekeeper,
                true,
                true,
                Some(999),
                "app",
                Some(&install)
            )["healthy"],
            false
        );
        assert_eq!(
            status(Profile::Gatewall, true, true, Some(123), "", Some(&install))["healthy"],
            false
        );
    }
}
