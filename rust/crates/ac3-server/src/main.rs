//! AC3-X HTTP server — Axum port of the Python Flask application.
//!
//! Endpoints, payloads, limits, and security headers match `app.py`:
//!
//! ```text
//! GET  /                 web UI
//! POST /encrypt          {message, mode?} -> {ciphertext, mode}
//! POST /decrypt          {ciphertext}     -> {plaintext, mode}
//! POST /encrypt-file     multipart 'file' -> downloadable .ac3
//! POST /decrypt-file     multipart 'file' -> decrypted download
//! GET  /health           liveness probe
//! ```
//!
//! Deployment posture is deliberately conservative: the listener binds
//! loopback only, bodies are capped at 64 MB, text at 8 MB, and the server
//! never logs plaintext or ciphertext.  CORS is off unless
//! `AC3_ALLOWED_ORIGINS` names exact origins.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Multipart, Request, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use base64::Engine as _;
use rand::RngCore;
use serde_json::{json, Value};
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

use ac3::{Ac3Error, CMainController, Mode};

/// Multipart / request body cap (matches `app.py`).
const MAX_UPLOAD_BYTES: usize = 64 * 1024 * 1024;
/// Single text message cap (CPU guard, matches `app.py`).
const MAX_TEXT_BYTES: usize = 8 * 1024 * 1024;
/// Web UI, embedded so the binary is self-contained.
const INDEX_HTML: &str = include_str!("index.html");
/// Loopback only, matching the Flask deployment.
const BIND_ADDR: [u8; 4] = [127, 0, 0, 1];

#[derive(Clone)]
struct AppState {
    controller: Arc<CMainController>,
    rate: Arc<RateLimiter>,
}

// ---------------------------------------------------------------------------
// rate limiting (per-IP fixed window, same semantics as app.py)
// ---------------------------------------------------------------------------

struct RateLimiter {
    limit: u32,
    buckets: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl RateLimiter {
    fn new(limit: u32) -> Self {
        Self {
            limit,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Count one request for `ip`; returns false when the window is full.
    fn allow(&self, ip: IpAddr) -> bool {
        if self.limit == 0 {
            return true;
        }
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let mut buckets = self.buckets.lock().expect("rate limiter mutex poisoned");

        let (start, count) = buckets.get(&ip).copied().unwrap_or((now, 0));
        let (start, count) = if now.duration_since(start) >= window {
            (now, 0)
        } else {
            (start, count)
        };
        let count = count + 1;
        buckets.insert(ip, (start, count));

        // Bound memory: drop stale buckets once the table grows large.
        if buckets.len() > 10_000 {
            buckets.retain(|_, (start, _)| now.duration_since(*start) < window);
        }
        count <= self.limit
    }
}

async fn rate_limit(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    if !state.rate.allow(addr.ip()) {
        tracing::warn!(client = %addr.ip(), "rate limit exceeded");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error": "Rate limit exceeded. Try again shortly."})),
        )
            .into_response();
    }
    next.run(req).await
}

// ---------------------------------------------------------------------------
// security headers + CSP nonce
// ---------------------------------------------------------------------------

/// Per-request CSP nonce handed from the middleware to the index handler.
#[derive(Clone)]
struct CspNonce(String);

async fn security_headers(mut req: Request, next: Next) -> Response {
    let is_html = req.uri().path() == "/";
    let nonce = if is_html {
        let nonce = new_nonce();
        req.extensions_mut().insert(CspNonce(nonce.clone()));
        Some(nonce)
    } else {
        None
    };

    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );
    // Bodies carry plaintext or ciphertext — never cache them.
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    let csp = match nonce {
        Some(nonce) => format!(
            "default-src 'none'; script-src 'nonce-{nonce}'; \
             style-src 'nonce-{nonce}'; img-src 'self' data:; \
             connect-src 'self'; base-uri 'none'; form-action 'self'; \
             frame-ancestors 'none'"
        ),
        None => "default-src 'none'; frame-ancestors 'none'; base-uri 'none'".to_string(),
    };
    if let Ok(value) = HeaderValue::from_str(&csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, value);
    }
    // Don't advertise the stack.
    headers.remove(header::SERVER);
    res
}

fn new_nonce() -> String {
    let mut raw = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

// ---------------------------------------------------------------------------
// 413 mapping (DefaultBodyLimit emits plain text; app.py emits JSON)
// ---------------------------------------------------------------------------

async fn map_payload_too_large(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    if res.status() == StatusCode::PAYLOAD_TOO_LARGE {
        let message = format!(
            "Request exceeds the {} MB upload limit",
            MAX_UPLOAD_BYTES / (1024 * 1024)
        );
        let body = json!({ "error": message }).to_string();
        *res.body_mut() = Body::from(body);
        res.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    res
}

// ---------------------------------------------------------------------------
// error type
// ---------------------------------------------------------------------------

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }
}

impl From<Ac3Error> for ApiError {
    fn from(err: Ac3Error) -> Self {
        Self::bad_request(err.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

// ---------------------------------------------------------------------------
// pages
// ---------------------------------------------------------------------------

async fn index(Extension(nonce): Extension<CspNonce>) -> Html<String> {
    Html(INDEX_HTML.replace("{{CSP_NONCE}}", &nonce.0))
}

async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "version": 5,
        "algorithm": "ac3x",
        "modes": ["fips", "classic", "siv", "session"],
    }))
}

// ---------------------------------------------------------------------------
// text endpoints
// ---------------------------------------------------------------------------

fn require_json_content_type(headers: &HeaderMap) -> Result<(), ApiError> {
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(';')
                .next()
                .map(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if !is_json {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Expected application/json",
        ));
    }
    Ok(())
}

fn parse_json_object(body: &Bytes) -> Value {
    // Python uses get_json(silent=True) or {}.  A malformed body therefore
    // reaches the field checks as an empty object.
    serde_json::from_slice::<Value>(body)
        .ok()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}))
}

fn object_string<'a>(object: &'a Value, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str)
}

fn valid_text_mode(raw: Option<&str>) -> Result<String, ApiError> {
    let mode = raw.unwrap_or("fips").to_ascii_lowercase();
    if matches!(mode.as_str(), "fips" | "classic" | "siv" | "session") {
        Ok(mode)
    } else {
        Err(ApiError::bad_request(format!(
            "Unknown mode {mode:?}; expected 'fips', 'classic', 'siv', or 'session'."
        )))
    }
}

async fn encrypt_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    require_json_content_type(&headers)?;
    let data = parse_json_object(&body);

    let message = object_string(&data, "message")
        .filter(|message| !message.is_empty())
        .ok_or_else(|| ApiError::bad_request("Missing or empty 'message' parameter"))?;
    let mode_name = valid_text_mode(object_string(&data, "mode"))?;
    if message.len() > MAX_TEXT_BYTES {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "Message exceeds {} MB limit",
                MAX_TEXT_BYTES / (1024 * 1024)
            ),
        ));
    }

    let mode = Mode::parse(&mode_name)?;
    let token = state.controller.encrypt(message, mode)?;
    tracing::info!(
        mode = %mode,
        input_chars = message.chars().count(),
        output_chars = token.len(),
        "encrypt"
    );
    Ok(Json(json!({ "ciphertext": token, "mode": mode_name })))
}

fn detect_mode(token: &str) -> &'static str {
    if token.starts_with("AC3F.") {
        "fips"
    } else if token.starts_with("AC3S.") {
        "siv"
    } else if token.starts_with("AC3E.") {
        "session"
    } else {
        "classic"
    }
}

async fn decrypt_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    require_json_content_type(&headers)?;
    let data = parse_json_object(&body);

    let token = object_string(&data, "ciphertext")
        .filter(|token| !token.is_empty())
        .ok_or_else(|| ApiError::bad_request("Missing or empty 'ciphertext' parameter"))?;
    if token.len() > MAX_TEXT_BYTES * 2 {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Ciphertext too large",
        ));
    }

    let message = state.controller.decrypt(token)?;
    let mode = detect_mode(token);
    tracing::info!(
        mode,
        input_chars = token.len(),
        output_chars = message.chars().count(),
        "decrypt"
    );
    Ok(Json(json!({ "plaintext": message, "mode": mode })))
}

// ---------------------------------------------------------------------------
// file endpoints
// ---------------------------------------------------------------------------

struct Upload {
    filename: String,
    payload: Bytes,
    mode: Option<String>,
}

async fn read_upload(mut multipart: Multipart) -> Result<Upload, ApiError> {
    let mut file: Option<(String, Bytes)> = None;
    let mut mode: Option<String> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|_| ApiError::bad_request("Malformed multipart body"))?
    {
        match field.name() {
            Some("file") => {
                if file.is_some() {
                    continue;
                }
                let filename = field.file_name().unwrap_or("").to_string();
                let payload = field
                    .bytes()
                    .await
                    .map_err(|_| ApiError::bad_request("Could not read uploaded file"))?;
                file = Some((filename, payload));
            }
            Some("mode") => {
                mode = Some(field.text().await.unwrap_or_default());
            }
            _ => {}
        }
    }

    let (filename, payload) = match file {
        Some(upload) => upload,
        None => return Err(ApiError::bad_request("Missing multipart 'file' field")),
    };
    if filename.is_empty() {
        return Err(ApiError::bad_request("No file selected"));
    }
    if payload.is_empty() {
        return Err(ApiError::bad_request("Uploaded file is empty"));
    }
    Ok(Upload {
        filename,
        payload,
        mode,
    })
}

async fn encrypt_file_handler(
    State(state): State<AppState>,
    multipart: Multipart,
) -> Result<Response, ApiError> {
    let upload = read_upload(multipart).await?;
    let raw_mode = upload.mode.as_deref().unwrap_or("fips");
    let mode_name = raw_mode.trim().to_ascii_lowercase();
    if !matches!(mode_name.as_str(), "fips" | "classic") {
        return Err(ApiError::bad_request(format!(
            "Unknown mode {raw_mode:?}; expected 'fips' or 'classic'."
        )));
    }
    let mode = Mode::parse(&mode_name)?;
    let plaintext_len = upload.payload.len();
    let blob = state
        .controller
        .encrypt_bytes(&upload.payload, mode, None)?;
    tracing::info!(
        mode = %mode,
        filename = %upload.filename,
        input_bytes = plaintext_len,
        output_bytes = blob.len(),
        "encrypt-file"
    );
    let name = safe_download_name(&upload.filename, ".ac3");
    Ok(attachment(blob, &name))
}

async fn decrypt_file_handler(
    State(state): State<AppState>,
    multipart: Multipart,
) -> Result<Response, ApiError> {
    let upload = read_upload(multipart).await?;
    let input_len = upload.payload.len();
    let blob = state.controller.decrypt_bytes(&upload.payload)?;
    let mut name = safe_download_name(&upload.filename, "");
    if let Some(stripped) = name.strip_suffix(".ac3") {
        name = stripped.to_string();
    }
    if name.is_empty() || name == "." || name == ".." {
        name = "download.bin".to_string();
    }
    tracing::info!(
        filename = %name,
        input_bytes = input_len,
        output_bytes = blob.len(),
        "decrypt-file"
    );
    Ok(attachment(blob, &name))
}

fn safe_download_name(name: &str, suffix: &str) -> String {
    let normalized = name.replace('\\', "/");
    let base = normalized.rsplit('/').next().unwrap_or(&normalized);
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && *c != '"')
        .collect();
    let cleaned = cleaned.trim();
    let cleaned = if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "download.bin"
    } else {
        cleaned
    };
    format!("{cleaned}{suffix}")
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn content_disposition(name: &str) -> String {
    let fallback: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!(
        "attachment; filename*=UTF-8''{}; filename=\"{}\"",
        percent_encode(name),
        fallback
    )
}

fn attachment(bytes: Vec<u8>, name: &str) -> Response {
    let mut res = Response::new(Body::from(bytes));
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(value) = HeaderValue::from_str(&content_disposition(name)) {
        res.headers_mut().insert(header::CONTENT_DISPOSITION, value);
    }
    res
}

// ---------------------------------------------------------------------------
// router / config
// ---------------------------------------------------------------------------

fn build_cors() -> Option<CorsLayer> {
    let origins: Vec<HeaderValue> = std::env::var("AC3_ALLOWED_ORIGINS")
        .ok()?
        .split(',')
        .map(str::trim)
        .filter(|origin| !origin.is_empty())
        .filter_map(|origin| match HeaderValue::from_str(origin) {
            Ok(value) => Some(value),
            Err(_) => {
                tracing::warn!(%origin, "ignoring invalid AC3_ALLOWED_ORIGINS entry");
                None
            }
        })
        .collect();
    if origins.is_empty() {
        return None;
    }
    Some(
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([Method::GET, Method::POST])
            .allow_headers([header::CONTENT_TYPE]),
    )
}

fn app(state: AppState) -> Router {
    let rate_state = state.clone();
    let mut router = Router::new()
        .route("/", get(index))
        .route("/health", get(health))
        .route("/encrypt", post(encrypt_message))
        .route("/decrypt", post(decrypt_message))
        .route("/encrypt-file", post(encrypt_file_handler))
        .route("/decrypt-file", post(decrypt_file_handler))
        .with_state(state);

    if let Some(cors) = build_cors() {
        router = router.layer(cors);
    }

    router
        .layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES))
        .layer(middleware::from_fn(map_payload_too_large))
        .layer(TraceLayer::new_for_http())
        .layer(middleware::from_fn_with_state(rate_state, rate_limit))
        .layer(middleware::from_fn(security_headers))
}

fn rate_limit_from_env() -> u32 {
    std::env::var("AC3_RATE_LIMIT")
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .unwrap_or(120)
}

fn port_from_env() -> u16 {
    std::env::var("AC3_PORT")
        .ok()
        .and_then(|value| value.trim().parse::<u16>().ok())
        .unwrap_or(8080)
}

fn init_logging() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("ac3_server=info,tower_http=info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_logging();

    if std::env::var("AC3_DEBUG")
        .map(|value| matches!(value.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
    {
        tracing::warn!("AC3_DEBUG is on — never expose a debug server to a network");
    }

    let controller = Arc::new(CMainController::new_default()?);
    let state = AppState {
        controller,
        rate: Arc::new(RateLimiter::new(rate_limit_from_env())),
    };

    let port = port_from_env();
    let addr = SocketAddr::from((BIND_ADDR, port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("AC3-X server listening on http://{addr}");
    axum::serve(
        listener,
        app(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_name_keeps_only_the_basename() {
        assert_eq!(
            safe_download_name("..\\evil/../../report.txt", ".ac3"),
            "report.txt.ac3"
        );
        assert_eq!(
            safe_download_name("C:\\Users\\me\\file.bin", ""),
            "file.bin"
        );
    }

    #[test]
    fn download_name_drops_control_characters() {
        assert_eq!(safe_download_name("a\u{0}b\u{7f}c.txt", ""), "abc.txt");
    }

    #[test]
    fn download_name_falls_back_for_empty_or_dot_paths() {
        assert_eq!(safe_download_name("", ".ac3"), "download.bin.ac3");
        assert_eq!(safe_download_name(".", ""), "download.bin");
        assert_eq!(safe_download_name("..", ""), "download.bin");
    }

    #[test]
    fn content_disposition_prefers_the_utf8_filename() {
        let header = content_disposition("a b-é.txt");
        assert!(header.starts_with("attachment; filename*=UTF-8''a%20b-%C3%A9.txt;"));
        assert!(header.contains("filename=\"a_b-_.txt\""));
    }

    #[test]
    fn rate_limiter_uses_a_fixed_window() {
        let limiter = RateLimiter::new(2);
        let ip = IpAddr::from([127, 0, 0, 1]);
        assert!(limiter.allow(ip));
        assert!(limiter.allow(ip));
        assert!(!limiter.allow(ip));
        assert!(limiter.allow(IpAddr::from([127, 0, 0, 2])));

        let unlimited = RateLimiter::new(0);
        for _ in 0..10 {
            assert!(unlimited.allow(ip));
        }
    }
}
