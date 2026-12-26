use crate::org_setup::OrgSetup;
use automation_application::setup::{self, Profile};
use axum::{
    Router,
    body::to_bytes,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine;
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor},
};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};
use tokio::sync::Mutex;

pub const MAX_BODY: usize = 256 * 1024;
pub struct SetupState {
    pub organization: String,
    pub repository: String,
    pub run_id: String,
    pub profile: Profile,
    pub token: String,
    pub origin: String,
    pub api: Arc<dyn OrgSetup>,
    pub post_lock: Mutex<()>,
}
impl SetupState {
    pub fn new(
        organization: String,
        repository: String,
        run_id: String,
        profile: Profile,
        origin: String,
        api: Arc<dyn OrgSetup>,
    ) -> crate::error::Result<Self> {
        setup::organization(&json!(organization))?;
        setup::run_target(&repository, &run_id)?;
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes)
            .map_err(|_| crate::error::message!("Secure setup token generation failed"))?;
        Ok(Self {
            organization,
            repository,
            run_id,
            profile,
            token: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
            origin,
            api,
            post_lock: Mutex::new(()),
        })
    }
}
fn error(status: StatusCode, message: &str) -> Response {
    let mut response = (status, axum::Json(json!({"ok":false,"error":message}))).into_response();
    // Admission may reject before consuming a large body. Do not reuse that
    // HTTP/1 connection with unread request bytes.
    response.headers_mut().insert(
        header::CONNECTION,
        header::HeaderValue::from_static("close"),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}
async fn security(State(state): State<Arc<SetupState>>, request: Request, next: Next) -> Response {
    let expected = state.origin.strip_prefix("http://").unwrap_or("");
    if request
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        != Some(expected)
    {
        return error(StatusCode::BAD_REQUEST, "Request host was rejected.");
    }
    let mut response = next.run(request).await;
    let h = response.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    h.insert(
        "X-Content-Type-Options",
        header::HeaderValue::from_static("nosniff"),
    );
    h.insert("X-Frame-Options", header::HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CONTENT_SECURITY_POLICY,header::HeaderValue::from_static("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' https://api.github.com; form-action https://github.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'"));
    response
}
async fn config(State(state): State<Arc<SetupState>>) -> Response {
    let mut nonce = [0u8; 3];
    if getrandom::fill(&mut nonce).is_err() {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Secure App-name generation unavailable.",
        );
    }
    let suffix = nonce.iter().map(|b| format!("{b:02x}")).collect::<String>();
    axum::Json(
        json!({"organization":state.organization,"repository":state.repository,"run_id":state.run_id,"profile":state.profile,
        "variable":state.profile.variable(),"secret":state.profile.secret(),"permissions":state.profile.permissions(),
        "app_name":setup::build_name(&state.organization,state.profile.app_name(),&suffix),"token":state.token}),
    ).into_response()
}
// Reject duplicate top-level fields rather than letting an overwritten org/PEM
// create disagreement between consent, parsing and the executable boundary.
struct Object(Value);
impl<'de> Deserialize<'de> for Object {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct ObjectVisitor;
        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = Object;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON object with unique fields")
            }
            fn visit_map<M: MapAccess<'de>>(
                self,
                mut map: M,
            ) -> std::result::Result<Object, M::Error> {
                let mut keys = HashSet::new();
                let mut result = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !keys.insert(key.clone()) {
                        return Err(serde::de::Error::custom("Duplicate field"));
                    }
                    result.insert(key, map.next_value::<Value>()?);
                }
                Ok(Object(Value::Object(result)))
            }
        }
        deserializer.deserialize_map(ObjectVisitor)
    }
}
async fn api(State(state): State<Arc<SetupState>>, request: Request) -> Response {
    if request
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        != Some(&state.origin)
    {
        return error(StatusCode::BAD_REQUEST, "Request origin was rejected.");
    }
    if request
        .headers()
        .get("X-Setup-Token")
        .and_then(|v| v.to_str().ok())
        != Some(&state.token)
    {
        return error(StatusCode::BAD_REQUEST, "Setup session token was rejected.");
    }
    if request.uri().query().is_some() {
        return error(
            StatusCode::BAD_REQUEST,
            "Query parameters are not accepted on setup API routes.",
        );
    }
    let path = request.uri().path().to_owned();
    let length = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if !length.is_some_and(|v| v > 0 && v <= MAX_BODY) {
        return error(
            StatusCode::BAD_REQUEST,
            "Request body is empty or too large.",
        );
    }
    let Ok(bytes) = to_bytes(request.into_body(), MAX_BODY).await else {
        return error(StatusCode::BAD_REQUEST, "Request body is too large.");
    };
    let Ok(Object(payload)) = serde_json::from_slice::<Object>(&bytes) else {
        return error(
            StatusCode::BAD_REQUEST,
            "Invalid JSON request; expected object with unique fields.",
        );
    };
    // Serialize writes and status/rerun checks for one operator session.
    let _guard = state.post_lock.lock().await;
    let state = state.clone();
    let result=tokio::task::spawn_blocking(move||->automation_application::Result<Value>{
        match path.as_str(){
            "/api/status"=>{
                let org=setup::organization(&payload["organization"])?;
                let slug=setup::app_slug(&payload["app_slug"])?;
                let mut status=state.api.status(&org,&slug,state.profile)?;
                status["ok"]=json!(true);Ok(status)
            }
            "/api/configure"=>{
                let org=setup::organization(&payload["organization"])?;
                let(id,key)=setup::credentials(&payload["app_id"],&payload["pem"])?;
                if payload.get("consent")==Some(&json!(false)){return Err(automation_domain::PolicyError("Explicit local consent was declined.".into()));}
                state.api.configure(&org,&id,&key,state.profile)?;
                Ok(json!({"ok":true,"message":"Organization variable and secret configured for all repositories."}))
            }
            "/api/rerun"=>{
                if state.repository.is_empty()||state.run_id.is_empty(){return Err(automation_domain::PolicyError("This setup session was not started with a repository and run ID.".into()));}
                // A failed/unknown installation cannot be bypassed with a direct
                // rerun POST; recheck current owner and healthy purpose scope.
                let status=state.api.status(&state.organization,"",state.profile)?;
                if status["healthy"]!=true{return Err(automation_domain::PolicyError("Setup is not verified healthy; failed jobs were not re-run.".into()));}
                state.api.rerun(&state.organization,&state.repository,&state.run_id)?;
                Ok(json!({"ok":true,"message":"Failed jobs queued for re-run."}))
            }
            _=>Err(automation_domain::PolicyError("Not found.".into())),
        }
    }).await;
    match result {
        Ok(Ok(value)) => axum::Json(value).into_response(),
        Ok(Err(message)) => error(StatusCode::BAD_REQUEST, &message.0),
        Err(_) => error(
            StatusCode::BAD_REQUEST,
            "Local setup operation failed; outcome may be unknown. Inspect before retry.",
        ),
    }
}
pub fn router(state: Arc<SetupState>, assets: PathBuf) -> Router {
    Router::new()
        .route("/setup-config", get(config))
        .route("/api/status", post(api))
        .route("/api/configure", post(api))
        .route("/api/rerun", post(api))
        .fallback_service(
            tower_http::services::ServeDir::new(assets).append_index_html_on_directories(true),
        )
        .layer(middleware::from_fn_with_state(state.clone(), security))
        .with_state(state)
}
pub struct Launch {
    pub organization: String,
    pub repository: String,
    pub run_id: String,
    pub profile: Profile,
    pub port: u16,
    pub no_browser: bool,
    pub assets: PathBuf,
}
pub async fn serve(options: Launch) -> crate::error::Result<()> {
    let listener =
        tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, options.port)))
            .await?;
    let origin = format!("http://127.0.0.1:{}", listener.local_addr()?.port());
    let state = Arc::new(SetupState::new(
        options.organization,
        options.repository,
        options.run_id,
        options.profile,
        origin.clone(),
        Arc::new(crate::org_setup::OperatorGithub),
    )?);
    if !options.assets.join("index.html").is_file() {
        crate::error::bail!(
            "Dioxus assets missing; build apps/org-app-setup before starting local setup"
        );
    }
    println!(
        "Gatekeeper App setup is available at {origin}\nIPv4 loopback only; stop with Ctrl+C after verification."
    );
    if !options.no_browser {
        #[cfg(target_os = "macos")]
        let _ = std::process::Command::new("open").arg(&origin).status();
        #[cfg(target_os = "linux")]
        let _ = std::process::Command::new("xdg-open").arg(&origin).status();
        #[cfg(target_os = "windows")]
        let _ = std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", &origin])
            .status();
    }
    axum::serve(listener, router(state, options.assets)).await?;
    Ok(())
}
