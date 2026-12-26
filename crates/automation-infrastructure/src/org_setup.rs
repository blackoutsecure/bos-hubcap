use crate::http::{Github, segment, success};
pub use automation_application::setup::OrgSetup;
use automation_application::{
    JsonHttp, Result,
    setup::{self, Profile},
};
use automation_domain::PolicyError;
use serde_json::{Value, json};
use std::{process::Command, time::Duration};
pub struct OperatorGithub;
fn operator() -> Result<Github> {
    let result = crate::capture_sensitive(
        Command::new("gh")
            .args(["auth", "token", "--hostname", "github.com"])
            .env_remove("GH_DEBUG"),
        Duration::from_secs(45),
        None,
    )?;
    if !result.success {
        return Err(PolicyError(
            "GitHub CLI authentication unavailable; run gh auth login.".into(),
        ));
    }
    Github::new(result.stdout.trim())
}
fn owner(http: &impl JsonHttp, org: &str) -> Result<()> {
    let user = success(http.request("GET", "/user", None)?)?;
    let user = user["login"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PolicyError("Cannot identify active gh account".into()))?;
    let membership = success(http.request(
        "GET",
        &format!("/orgs/{org}/memberships/{}", segment(user)),
        None,
    )?)?;
    setup::owner(&membership)
}
impl OrgSetup for OperatorGithub {
    fn status(&self, org: &str, slug: &str, profile: Profile) -> Result<Value> {
        let http = operator()?;
        owner(&http, org)?;
        let vars = success(http.request(
            "GET",
            &format!("/orgs/{org}/actions/variables?per_page=100"),
            None,
        )?)?;
        let secrets = success(http.request(
            "GET",
            &format!("/orgs/{org}/actions/secrets?per_page=100"),
            None,
        )?)?;
        let variable = vars["variables"]
            .as_array()
            .ok_or_else(|| PolicyError("Variable-name inventory unavailable".into()))?
            .iter()
            .find(|v| v["name"] == profile.variable());
        let secret_set = secrets["secrets"]
            .as_array()
            .ok_or_else(|| PolicyError("Secret-name inventory unavailable".into()))?
            .iter()
            .any(|v| v["name"] == profile.secret());
        let configured_id = variable
            .and_then(|v| v["value"].as_str())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let installations = http
            .request(
                "GET",
                &format!("/orgs/{org}/installations?per_page=100"),
                None,
            )
            .ok()
            .filter(|r| r.status == 200 && r.body["installations"].is_array())
            .map(|r| r.body);
        // Avoid falsely concluding absence in a truncated name/installation list.
        if vars["total_count"].as_u64().unwrap_or(0) > 100
            || secrets["total_count"].as_u64().unwrap_or(0) > 100
        {
            return Err(PolicyError(
                "Organization inventory requires pagination; no healthy status inferred".into(),
            ));
        }
        let installations = installations.filter(|i| i["total_count"].as_u64().unwrap_or(0) <= 100);
        Ok(setup::status(
            profile,
            variable.is_some(),
            secret_set,
            configured_id,
            slug,
            installations.as_ref(),
        ))
    }
    fn configure(&self, org: &str, id: &str, pem: &str, profile: Profile) -> Result<()> {
        let http = operator()?;
        owner(&http, org)?;
        let current = http.request(
            "GET",
            &format!("/orgs/{org}/actions/variables/{}", profile.variable()),
            None,
        )?;
        let (method, path, payload) = if current.status == 200 {
            (
                "PATCH",
                format!("/orgs/{org}/actions/variables/{}", profile.variable()),
                json!({"name":profile.variable(),"value":id,"visibility":"all"}),
            )
        } else if current.status == 404 {
            (
                "POST",
                format!("/orgs/{org}/actions/variables"),
                json!({"name":profile.variable(),"value":id,"visibility":"all"}),
            )
        } else {
            return Err(PolicyError(
                "Cannot inspect organization App variable; no write performed".into(),
            ));
        };
        success(http.request(method, &path, Some(&payload))?)?;
        // gh secret set is a fixed encrypted GitHub secret-storage tool binding,
        // not an owned Python/JS policy fallback. Key goes through stdin only.
        let result=crate::capture_sensitive(
            Command::new("gh").args(["secret","set",profile.secret(),"--org",org,"--visibility","all"]).env_remove("GH_DEBUG"),
            Duration::from_secs(45),Some(pem.as_bytes().to_vec())
        ).map_err(|_|PolicyError("PARTIAL: App variable written; secret storage unavailable or outcome unknown. Inspect before retry.".into()))?;
        if !result.success {
            return Err(PolicyError("PARTIAL: App variable written; secret storage failed. No rollback or healthy status claimed.".into()));
        }
        Ok(())
    }
    fn rerun(&self, org: &str, repo: &str, run: &str) -> Result<()> {
        let http = operator()?;
        owner(&http, org)?;
        let result = http.request(
            "POST",
            &format!("/repos/{repo}/actions/runs/{run}/rerun-failed-jobs"),
            Some(&json!({})),
        )?;
        if result.status != 201 {
            return Err(PolicyError(
                "Failed-jobs rerun rejected or outcome unknown; inspect before retry.".into(),
            ));
        }
        Ok(())
    }
}
