use automation_infrastructure::{Workspace, env, flag, output};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "bos-automation",
    version,
    about = "Retained automation hub policy runtimes"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}
#[derive(Subcommand)]
enum Commands {
    /// Normalize the seven published configuration outputs.
    UniversalConfig,
    /// Validate candidate ecosystems and emit findings (reporter enforces).
    ReleaseValidation,
    /// Render Markdown, HTML, JSON and optional PDF; enforce finding thresholds.
    JobReport,
    /// Lookup-first validated-patch remediation; never auto-merge.
    AiRemediationPr,
    /// Offline finding marker/hash/patch-admission inspection (JSON stdin).
    RemediationPolicy,
    /// Organization fanout using distinct dispatch and workflow-sync adapters.
    OrgKickerFanout,
    /// Run the separate, owner-authorized IPv4-loopback organization-App UI.
    OrgAppSetup {
        #[arg(long, default_value = "blackoutsecure")]
        organization: String,
        #[arg(long, default_value = "")]
        repository: String,
        #[arg(long, default_value = "")]
        run_id: String,
        #[arg(long,default_value="gatekeeper",value_parser=["gatekeeper","gatewall"])]
        profile: String,
        #[arg(long, default_value_t = 8765)]
        port: u16,
        #[arg(long)]
        no_browser: bool,
        #[arg(long, default_value = "target/dx/org-app-setup/release/web/public")]
        assets: std::path::PathBuf,
    },
    /// Inspect local App profile and validation policy without credentials.
    SetupPolicy,
    CheckPinnedActions,
    CheckReadmeHeader,
    PreflightRunnerConfig,
    ResolveHubRef,
    ResolveReleaseContext,
    ResolveReleaseTag,
    ResolveUpstreamVersion,
    ResolveDockerImageTags,
    ReleaseChangelog,
    RenderReleaseNotes,
    /// Legacy literal template-stage environment interface.
    RenderReleaseTemplate,
    ComposeDockerBuildArgs,
    CloudflarePagesComposeCommand,
    SniffBalenaPlatforms,
    /// Read-only legacy image-platform JSON parser.
    InspectBalenaPlatforms {
        path: Option<std::path::PathBuf>,
    },
    RenderBalenaYml,
    CfPagesHeadersGenerate,
    CfPagesRedirectsGenerate,
    StageDeployDir,
    CloudflareResolveId,
    CloudflareProjectExists,
    CloudflareZonePurge,
    DockerhubDescriptionPreflight,
    RenderDockerhubDescription,
    BalenaPreflight,
    BalenaInstall,
    BalenaResolveCli,
    BalenaLogin,
    BalenaPublish,
    BalenaLogout,
    CommitAndPush,
    DockerMultiarchManifest,
    ScoutEnrollPreflight,
    ScoutInstall,
    ScoutEnroll,
    ScoutEnrollmentSummary,
    ScoutScanPreflight,
    ScoutPrefetch,
    ScoutSarifPresence,
    NginxConfigValidate,
    BlockWorkflowPreflight,
    BlockWorkflowResolve,
    SyncBalenaVersion,
    BalenaBlockSummary,
    FleetWorkflowPlan,
    FleetWorkflowTemplates,
    FleetWorkflowSummary,
    OpenwrtBump,
    DockerWorkflowNamespace,
    DockerWorkflowImage,
    DockerWorkflowPreflight,
    DockerWorkflowPaths,
    DockerWorkflowResolve,
    DockerWorkflowPlatform,
    DockerWorkflowExportDigest,
    DockerWorkflowVerifyDigests,
    DockerBuildSummary,
    DockerManifestSummary,
    DockerScoutSummary,
    PagesAccount,
    PagesWorkflowPreflight,
    PagesDeployGate,
    PagesPrebuild,
    PagesPrepareArtifact,
    PagesHumans,
    PagesAuditPolicy,
    PagesAiBindings,
    PagesPurgeGate,
    PagesSummary,
    /// Registered first-party workflow policy; no arbitrary script execution.
    WorkflowRuntime {
        #[arg(value_parser=clap::builder::PossibleValuesParser::new(automation_infrastructure::workflow_runtime::OPERATIONS))]
        operation: Option<String>,
    },
    /// Resolve a published action ref, with bounded release/tag reads.
    ResolveLatestActionRef,
    /// Offline ref selection/ranking/rewriting, JSON request on stdin.
    RefPolicy,
    /// Maintain first-party action SHA pins.
    SyncActionPins {
        #[arg(long, required_unless_present = "write", conflicts_with = "write")]
        check: bool,
        #[arg(long)]
        write: bool,
        #[arg(long)]
        json: bool,
        #[arg(long, default_value = ".")]
        root: std::path::PathBuf,
    },
    /// Build the SPDX plus curated-overlay catalogue.
    BuildOsiCatalogue {
        #[arg(long, required_unless_present = "derive_overlay")]
        spdx: Option<std::path::PathBuf>,
        #[arg(long)]
        check: bool,
        #[arg(long)]
        derive_overlay: bool,
        #[arg(long, default_value = ".")]
        root: std::path::PathBuf,
    },
    FetchSpdx,
    /// Open/reuse one of the two fixed maintenance proposal branches.
    MaintenancePr {
        #[arg(value_parser=["pins","catalogue"])]
        kind: String,
    },
}

fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_target(false)
        .without_time()
        .with_writer(std::io::stderr)
        .init();
    match run(Cli::parse()) {
        Ok(code) => std::process::ExitCode::from(code),
        Err(error) => {
            // Never print Debug/error chains or provider bodies. Adapters return
            // bounded safe diagnostics; mask credential-shaped and known
            // credential-environment values again at the executable boundary.
            let mut diagnostic = automation_application::report::redact(&error.to_string(), "***");
            for (name, value) in std::env::vars_os() {
                let name = name.to_string_lossy();
                let value = value.to_string_lossy();
                if value.len() >= 8
                    && ["TOKEN", "SECRET", "PASSWORD", "PRIVATE_KEY", "API_KEY"]
                        .iter()
                        .any(|key| name.to_ascii_uppercase().contains(key))
                {
                    diagnostic = diagnostic.replace(value.as_ref(), "***");
                }
            }
            let diagnostic: String = diagnostic.chars().take(1000).collect();
            eprintln!(
                "::error::Automation command failed: {}",
                automation_application::report::annotation(&diagnostic)
            );
            std::process::ExitCode::FAILURE
        }
    }
}
fn run(cli: Cli) -> anyhow::Result<u8> {
    if matches!(
        &cli.command,
        Commands::UniversalConfig
            | Commands::JobReport
            | Commands::ResolveHubRef
            | Commands::ResolveReleaseContext
            | Commands::ResolveReleaseTag
            | Commands::ResolveUpstreamVersion
            | Commands::ResolveDockerImageTags
            | Commands::ReleaseChangelog
            | Commands::RenderReleaseNotes
            | Commands::ComposeDockerBuildArgs
            | Commands::CloudflarePagesComposeCommand
            | Commands::SniffBalenaPlatforms
            | Commands::RenderBalenaYml
            | Commands::CfPagesHeadersGenerate
            | Commands::CfPagesRedirectsGenerate
            | Commands::CloudflareResolveId
            | Commands::CloudflareProjectExists
            | Commands::CloudflareZonePurge
            | Commands::DockerhubDescriptionPreflight
            | Commands::RenderDockerhubDescription
            | Commands::BalenaResolveCli
            | Commands::BalenaPublish
            | Commands::CommitAndPush
            | Commands::DockerMultiarchManifest
            | Commands::ScoutEnroll
            | Commands::ScoutSarifPresence
            | Commands::NginxConfigValidate
            | Commands::BlockWorkflowResolve
            | Commands::FleetWorkflowPlan
            | Commands::FleetWorkflowTemplates
            | Commands::DockerWorkflowNamespace
            | Commands::DockerWorkflowImage
            | Commands::DockerWorkflowResolve
            | Commands::DockerWorkflowPlatform
            | Commands::PagesAccount
            | Commands::PagesDeployGate
            | Commands::PagesAiBindings
            | Commands::PagesPurgeGate
    ) && env("GITHUB_OUTPUT", "").is_empty()
    {
        eprintln!("::error::GITHUB_OUTPUT is required for this action runtime.");
        return Ok(1);
    }
    let result: automation_infrastructure::error::Result<u8> = match cli.command {
        Commands::DockerWorkflowNamespace => {
            Ok(automation_infrastructure::workflow_delivery::docker_namespace()?)
        }
        Commands::DockerWorkflowImage => {
            Ok(automation_infrastructure::workflow_delivery::docker_image()?)
        }
        Commands::DockerWorkflowPreflight => {
            Ok(automation_infrastructure::workflow_delivery::docker_preflight()?)
        }
        Commands::DockerWorkflowPaths => {
            Ok(automation_infrastructure::workflow_delivery::docker_paths()?)
        }
        Commands::DockerWorkflowResolve => {
            Ok(automation_infrastructure::workflow_delivery::docker_resolve()?)
        }
        Commands::DockerWorkflowPlatform => {
            Ok(automation_infrastructure::workflow_delivery::docker_platform()?)
        }
        Commands::DockerWorkflowExportDigest => {
            Ok(automation_infrastructure::workflow_delivery::docker_export_digest()?)
        }
        Commands::DockerWorkflowVerifyDigests => {
            Ok(automation_infrastructure::workflow_delivery::docker_verify_digests()?)
        }
        Commands::DockerBuildSummary => {
            Ok(automation_infrastructure::workflow_delivery::docker_build_summary()?)
        }
        Commands::DockerManifestSummary => {
            Ok(automation_infrastructure::workflow_delivery::docker_manifest_summary()?)
        }
        Commands::DockerScoutSummary => {
            Ok(automation_infrastructure::workflow_delivery::docker_scout_summary()?)
        }
        Commands::PagesAccount => {
            Ok(automation_infrastructure::workflow_delivery::pages_account()?)
        }
        Commands::PagesWorkflowPreflight => {
            Ok(automation_infrastructure::workflow_delivery::pages_preflight()?)
        }
        Commands::PagesDeployGate => {
            Ok(automation_infrastructure::workflow_delivery::pages_gate()?)
        }
        Commands::PagesPrebuild => {
            Ok(automation_infrastructure::workflow_delivery::pages_prebuild()?)
        }
        Commands::PagesPrepareArtifact => {
            Ok(automation_infrastructure::workflow_delivery::pages_prepare_artifact()?)
        }
        Commands::PagesHumans => Ok(automation_infrastructure::workflow_delivery::pages_humans()?),
        Commands::PagesAuditPolicy => {
            Ok(automation_infrastructure::workflow_delivery::pages_audit_policy()?)
        }
        Commands::PagesAiBindings => {
            Ok(automation_infrastructure::workflow_delivery::pages_ai_bindings()?)
        }
        Commands::PagesPurgeGate => {
            Ok(automation_infrastructure::workflow_delivery::pages_purge_gate()?)
        }
        Commands::PagesSummary => {
            Ok(automation_infrastructure::workflow_delivery::pages_summary()?)
        }
        Commands::BlockWorkflowPreflight => {
            Ok(automation_infrastructure::workflow_platform::block_preflight()?)
        }
        Commands::BlockWorkflowResolve => {
            Ok(automation_infrastructure::workflow_platform::block_resolve()?)
        }
        Commands::SyncBalenaVersion => {
            Ok(automation_infrastructure::workflow_platform::sync_manifest()?)
        }
        Commands::BalenaBlockSummary => {
            Ok(automation_infrastructure::workflow_platform::block_summary()?)
        }
        Commands::FleetWorkflowPlan => {
            Ok(automation_infrastructure::workflow_platform::fleet_plan()?)
        }
        Commands::FleetWorkflowTemplates => {
            Ok(automation_infrastructure::workflow_platform::fleet_templates()?)
        }
        Commands::FleetWorkflowSummary => {
            Ok(automation_infrastructure::workflow_platform::fleet_summary()?)
        }
        Commands::OpenwrtBump => Ok(automation_infrastructure::workflow_platform::openwrt_bump()?),
        Commands::WorkflowRuntime { operation } => {
            let operation = operation.unwrap_or_else(|| env("BOS_WORKFLOW_OPERATION", ""));
            automation_infrastructure::workflow_runtime::run(&operation)
        }
        Commands::CommitAndPush => automation_infrastructure::container_git::git_publish(),
        Commands::DockerMultiarchManifest => automation_infrastructure::container_git::manifest(),
        Commands::ScoutEnrollPreflight => {
            automation_infrastructure::container_git::scout_enroll_preflight()
        }
        Commands::ScoutInstall => automation_infrastructure::container_git::scout_install(),
        Commands::ScoutEnroll => automation_infrastructure::container_git::scout_enroll(),
        Commands::ScoutEnrollmentSummary => {
            automation_infrastructure::container_git::scout_summary()
        }
        Commands::ScoutScanPreflight => {
            automation_infrastructure::container_git::scout_scan_preflight()
        }
        Commands::ScoutPrefetch => automation_infrastructure::container_git::scout_prefetch(),
        Commands::ScoutSarifPresence => automation_infrastructure::container_git::scout_sarif(),
        Commands::NginxConfigValidate => automation_infrastructure::container_git::nginx_validate(),
        Commands::BalenaPreflight => automation_infrastructure::balena_publication::preflight(),
        Commands::BalenaInstall => automation_infrastructure::balena_publication::install(),
        Commands::BalenaResolveCli => automation_infrastructure::balena_publication::resolve(),
        Commands::BalenaLogin => automation_infrastructure::balena_publication::login(),
        Commands::BalenaPublish => automation_infrastructure::balena_publication::publish(),
        Commands::BalenaLogout => automation_infrastructure::balena_publication::logout(),
        Commands::CloudflareResolveId => automation_infrastructure::provider_release::cf_id(),
        Commands::CloudflareProjectExists => {
            automation_infrastructure::provider_release::cf_project()
        }
        Commands::CloudflareZonePurge => automation_infrastructure::provider_release::cf_purge(),
        Commands::DockerhubDescriptionPreflight => {
            automation_infrastructure::provider_release::dockerhub_preflight()
        }
        Commands::RenderDockerhubDescription => {
            automation_infrastructure::provider_release::dockerhub_render()
        }
        Commands::RemediationPolicy => {
            use std::io::Read;
            let mut raw = String::new();
            std::io::stdin()
                .take(8 * 1024 * 1024)
                .read_to_string(&mut raw)?;
            println!(
                "{}",
                automation_application::remediation::inspect(&serde_json::from_str(&raw)?)?
            );
            Ok(0)
        }
        Commands::ComposeDockerBuildArgs => automation_infrastructure::delivery_files::build_args(),
        Commands::CloudflarePagesComposeCommand => {
            automation_infrastructure::delivery_files::pages_command()
        }
        Commands::SniffBalenaPlatforms => automation_infrastructure::delivery_files::sniff(),
        Commands::InspectBalenaPlatforms { path } => {
            let document = path
                .and_then(|p| std::fs::read_to_string(p).ok())
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                .unwrap_or(serde_json::Value::Null);
            println!(
                "{}",
                automation_application::delivery_files::sniff(&document)
            );
            Ok(0)
        }
        Commands::RenderBalenaYml => automation_infrastructure::delivery_files::balena(),
        Commands::CfPagesHeadersGenerate => {
            automation_infrastructure::delivery_files::generated(true)
        }
        Commands::CfPagesRedirectsGenerate => {
            automation_infrastructure::delivery_files::generated(false)
        }
        Commands::StageDeployDir => automation_infrastructure::delivery_files::stage(),
        Commands::ResolveHubRef => automation_infrastructure::release_metadata::hub_ref(),
        Commands::ResolveReleaseContext => automation_infrastructure::release_metadata::context(),
        Commands::ResolveReleaseTag => automation_infrastructure::release_metadata::tag(),
        Commands::ResolveUpstreamVersion => automation_infrastructure::release_metadata::upstream(),
        Commands::ResolveDockerImageTags => automation_infrastructure::release_metadata::docker(),
        Commands::ReleaseChangelog => automation_infrastructure::release_metadata::changelog(),
        Commands::RenderReleaseNotes => automation_infrastructure::release_metadata::notes(),
        Commands::RenderReleaseTemplate => {
            automation_infrastructure::release_metadata::template_only()
        }
        Commands::CheckPinnedActions => automation_infrastructure::admission::pinned(),
        Commands::CheckReadmeHeader => automation_infrastructure::admission::readme(),
        Commands::PreflightRunnerConfig => automation_infrastructure::admission::preflight(),
        Commands::SetupPolicy => {
            use std::io::Read;
            let mut raw = String::new();
            std::io::stdin().take(262144).read_to_string(&mut raw)?;
            println!(
                "{}",
                automation_application::setup::inspect(&serde_json::from_str(&raw)?)?
            );
            Ok(0)
        }
        Commands::OrgAppSetup {
            organization,
            repository,
            run_id,
            profile,
            port,
            no_browser,
            assets,
        } => {
            tokio::runtime::Runtime::new()?.block_on(
                automation_infrastructure::setup_server::serve(
                    automation_infrastructure::setup_server::Launch {
                        organization,
                        repository,
                        run_id,
                        profile: if profile == "gatekeeper" {
                            automation_application::setup::Profile::Gatekeeper
                        } else {
                            automation_application::setup::Profile::Gatewall
                        },
                        port,
                        no_browser,
                        assets,
                    },
                ),
            )?;
            Ok(0)
        }
        Commands::OrgKickerFanout => automation_infrastructure::fanout::run(),
        Commands::AiRemediationPr => automation_infrastructure::remediation::run(),
        Commands::MaintenancePr { kind } => {
            let root = Workspace(std::env::current_dir()?);
            let http = automation_infrastructure::http::Github::new(&env("GH_TOKEN", ""))?;
            automation_application::maintenance_pr::propose(
                &root,
                &http,
                if kind == "pins" {
                    automation_application::maintenance_pr::Kind::Pins
                } else {
                    automation_application::maintenance_pr::Kind::Catalogue
                },
                &env("GITHUB_REPOSITORY", ""),
                &env("GITHUB_REF_NAME", ""),
                &env("SPDX_REF", ""),
            )?;
            Ok(0)
        }
        Commands::FetchSpdx => automation_infrastructure::maintenance::fetch_spdx(),
        Commands::BuildOsiCatalogue {
            spdx,
            check,
            derive_overlay,
            root,
        } => automation_infrastructure::maintenance::catalog(
            &root,
            spdx.as_deref(),
            check,
            derive_overlay,
        ),
        Commands::SyncActionPins {
            write, json, root, ..
        } => automation_infrastructure::maintenance::sync_pins(&root, write, json),
        Commands::RefPolicy => {
            use std::io::Read;
            let mut raw = String::new();
            std::io::stdin()
                .take(8 * 1024 * 1024)
                .read_to_string(&mut raw)?;
            let result = automation_application::refs::inspect(&serde_json::from_str(&raw)?)?;
            println!("{}", serde_json::to_string(&result)?);
            Ok(0)
        }
        Commands::ResolveLatestActionRef => {
            let repo = env("INPUT_REPOSITORY", "");
            let http = automation_infrastructure::http::Github::new(&env("GITHUB_TOKEN", ""))?;
            let result = automation_application::resolver::resolve(
                &http,
                repo.trim(),
                env("INPUT_CHANNEL", "auto").trim(),
                env("INPUT_SOURCE", "auto").trim(),
                env("INPUT_TAG_PATTERN", "").trim(),
            )?;
            for (key, value) in result.as_object().unwrap() {
                output(key, value.as_str().unwrap_or(""), None)?;
            }
            println!(
                "{} -> {} @ {} (via {})",
                repo,
                result["tag"].as_str().unwrap(),
                result["sha"].as_str().unwrap(),
                result["source"].as_str().unwrap()
            );
            Ok(0)
        }
        Commands::JobReport => automation_infrastructure::report::run(),
        Commands::ReleaseValidation => {
            let raw_config =
                std::env::var("RELEASE_VALIDATION_CONFIG").unwrap_or_else(|_| "{}".into());
            let config = match serde_json::from_str::<serde_json::Value>(&raw_config) {
                Ok(v) if v.is_object() => v,
                _ => {
                    eprintln!("::error::Release validation config must be a JSON object");
                    return Ok(2);
                }
            };
            let files = Workspace(std::env::current_dir()?);
            let result = automation_application::release::validate(
                &files,
                &files,
                &config,
                env("RELEASE_VALIDATION_EXPECTED_TAG", "").trim(),
                env("RELEASE_VALIDATION_KIND", "artifact").trim(),
                "python3",
            )?;
            if env("GITHUB_OUTPUT", "").is_empty() {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                output(
                    "findings",
                    &serde_json::to_string(&result.findings)?,
                    Some("__BOS_RELEASE_FINDINGS__"),
                )?;
                output("commands", &serde_json::to_string(&result.commands)?, None)?;
                output("passed", &result.passed.to_string(), None)?;
            }
            Ok(0)
        }
        Commands::UniversalConfig => {
            use automation_application::Files;
            let files = Workspace(std::env::current_dir()?);
            let path = env("CONFIG_PATH", ".github/bos-universal-config.json");
            let read = |p: &str| -> anyhow::Result<serde_json::Value> {
                match serde_json::from_str(&files.read(p)?) {
                    Ok(v) => Ok(v),
                    Err(error) => {
                        eprintln!(
                            "::error file={p}::Invalid JSON at line {}, column {}.",
                            error.line(),
                            error.column()
                        );
                        anyhow::bail!("Invalid JSON")
                    }
                }
            };
            let cfg = if files.exists(&path) {
                read(&path)?
            } else if flag("ALLOW_MISSING", false) {
                serde_json::json!({})
            } else {
                eprintln!("::error file={path}::Required config file not found.");
                return Ok(1);
            };
            let global_path = env("GLOBAL_CONFIG_PATH", "");
            let use_global = env("USE_GLOBAL_CONFIG", "auto").trim().to_lowercase();
            let global = if use_global != "false" && !global_path.trim().is_empty() {
                if files.exists(global_path.trim()) {
                    read(global_path.trim())?
                } else if use_global == "true" {
                    eprintln!("::error file={global_path}::Required global config file not found.");
                    return Ok(1);
                } else {
                    serde_json::json!({})
                }
            } else {
                serde_json::json!({})
            };
            let pyproject = if files.exists("pyproject.toml") {
                Some(files.read("pyproject.toml")?)
            } else {
                None
            };
            let normalized = match automation_application::config::normalize(
                cfg,
                global,
                pyproject.as_deref(),
                flag("REQUIRE_MARKETPLACE_ENABLED", false),
            ) {
                Ok(n) => n,
                Err(error) => {
                    eprintln!(
                        "::error file={path}::{}",
                        automation_application::report::redact(&error.0, "***")
                    );
                    return Ok(1);
                }
            };
            let summary = normalized.summary(&env("SUMMARY_CONTEXT", ""));
            let summary_path = env("GITHUB_STEP_SUMMARY", "");
            if !summary_path.is_empty() {
                automation_infrastructure::append(&summary_path, &summary)?;
            }
            if !normalized.missing.is_empty() {
                for field in &normalized.missing {
                    eprintln!(
                        "::error file={path}::Required applicable configuration is unset: {field}."
                    );
                }
                return Ok(1);
            }
            println!("{}", normalized.console(&env("SUMMARY_CONTEXT", "")));
            for (key, value) in normalized.outputs {
                output(
                    &key,
                    &serde_json::to_string(&value)?,
                    if key == "cfg" {
                        Some("__BOS_EOF__")
                    } else {
                        None
                    },
                )?;
            }
            Ok(0)
        }
    };
    Ok(result?)
}
