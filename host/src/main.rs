//! VTaaS host: an Axum server that proves the guest program with RISC Zero
//! and verifies the resulting receipt before answering.

use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Instant};

use axum::{
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hmac::{Hmac, Mac};
use methods::{VTAAS_GUEST_ELF, VTAAS_GUEST_ID};
use risc0_zkvm::{
    default_prover, sha::Digest, ExecutorEnv, InnerReceipt, ProverOpts, Receipt, VerifierContext,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;
use tokio::sync::Semaphore;
use tower_http::cors::CorsLayer;
use vtaas_core::{success_rate, PatientRecord, TrialResult};

type HmacSha256 = Hmac<Sha256>;
type ApiError = (StatusCode, Json<serde_json::Value>);

/// Only this role may submit data for proving.
const PROVER_ROLE: &str = "researcher";

// ── Config ──────────────────────────────────────────────────────────────────

struct AppState {
    /// institution id -> HMAC secret. Loaded from the environment, never from source.
    institution_keys: HashMap<String, Vec<u8>>,
    max_signature_age_secs: i64,
    /// Proving is CPU and memory heavy: run one proof at a time.
    prover_slot: Semaphore,
}

fn load_institution_keys() -> HashMap<String, Vec<u8>> {
    // Format: VTAAS_INSTITUTION_KEYS="HOSP-AIIMS-001=<secret>,HOSP-CMC-002=<secret>"
    let raw = std::env::var("VTAAS_INSTITUTION_KEYS").unwrap_or_default();
    let mut keys = HashMap::new();
    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (id, secret) = entry
            .split_once('=')
            .unwrap_or_else(|| panic!("VTAAS_INSTITUTION_KEYS entry must be ID=SECRET"));
        let (id, secret) = (id.trim(), secret.trim());
        assert!(
            !secret.starts_with("replace-with"),
            "secret for {id} is still the placeholder from .env.example"
        );
        assert!(
            secret.len() >= 32,
            "secret for {id} is too short: use at least 32 random characters (e.g. `openssl rand -hex 32`)"
        );
        keys.insert(id.to_string(), secret.as_bytes().to_vec());
    }
    keys
}

// ── Request / response types ────────────────────────────────────────────────

#[derive(Deserialize)]
struct ProveRequest {
    patients: Vec<PatientRecord>,
    institution_id: String,
    role: String,
    /// RFC 3339 time at which the session was signed.
    timestamp: String,
    /// hex(HMAC-SHA256(secret, "{institution_id}|{role}|{timestamp}"))
    signature: String,
}

/// Contains the result, the method ID and the receipt. No patient records.
#[derive(Serialize)]
struct ProveResponse {
    verified: bool,
    success_rate: u32,
    method_id: String,
    /// base64(bincode(Receipt)). Its journal holds only `TrialResult`.
    receipt: String,
    prove_time_ms: u128,
    verify_time_ms: f64,
}

#[derive(Deserialize)]
struct VerifyRequest {
    receipt: String,
    /// Method ID the verifier expects. Defaults to this server's guest.
    method_id: Option<String>,
}

#[derive(Serialize)]
struct VerifyResponse {
    verified: bool,
    success_rate: u32,
    method_id: String,
    verify_time_ms: f64,
}

fn err(code: StatusCode, msg: impl Into<String>) -> ApiError {
    (code, Json(json!({ "verified": false, "error": msg.into() })))
}

fn method_id() -> Digest {
    Digest::from(VTAAS_GUEST_ID)
}

// ── Security: institutional HMAC + role check ───────────────────────────────

fn authenticate(state: &AppState, req: &ProveRequest) -> Result<(), ApiError> {
    let unauthorized = |m: &str| err(StatusCode::UNAUTHORIZED, m);

    let secret = state
        .institution_keys
        .get(&req.institution_id)
        .ok_or_else(|| unauthorized("unknown institution"))?;

    let signed_at = chrono::DateTime::parse_from_rfc3339(&req.timestamp)
        .map_err(|_| unauthorized("timestamp must be RFC 3339"))?;
    let age = chrono::Utc::now().timestamp() - signed_at.timestamp();
    if !(-60..=state.max_signature_age_secs).contains(&age) {
        return Err(unauthorized("signature expired: sign the session again"));
    }

    let sig = hex::decode(&req.signature).map_err(|_| unauthorized("signature must be hex"))?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(format!("{}|{}|{}", req.institution_id, req.role, req.timestamp).as_bytes());
    // Full-length, constant-time comparison.
    mac.verify_slice(&sig)
        .map_err(|_| unauthorized("invalid institutional signature"))?;

    if req.role != PROVER_ROLE {
        return Err(err(
            StatusCode::FORBIDDEN,
            format!("role '{}' cannot submit data for proving", req.role),
        ));
    }
    Ok(())
}

// ── Integrity: real receipt verification ────────────────────────────────────

/// Checks the receipt against `expected_id`, then reads the result from the journal.
/// Returns the result and how long `Receipt::verify` took.
fn verify_receipt(receipt: &Receipt, expected_id: Digest) -> Result<(TrialResult, f64), String> {
    // Defence in depth: a fake (dev-mode) receipt is never acceptable.
    if matches!(receipt.inner, InnerReceipt::Fake(_)) {
        return Err("fake (dev-mode) receipt rejected".into());
    }
    // Explicitly a non-dev-mode verifier: only real cryptographic receipts pass.
    let ctx = VerifierContext::default().with_dev_mode(false);
    let start = Instant::now();
    receipt
        .verify_with_context(&ctx, expected_id)
        .map_err(|e| format!("receipt verification failed: {e}"))?;
    let verify_ms = start.elapsed().as_secs_f64() * 1000.0;

    let result: TrialResult = receipt
        .journal
        .decode()
        .map_err(|e| format!("journal is not a TrialResult: {e}"))?;
    if result.success_rate > 100 {
        return Err("journal holds an out-of-range rate".into());
    }
    Ok((result, verify_ms))
}

// ── Handlers ────────────────────────────────────────────────────────────────

async fn prove(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ProveRequest>,
) -> Result<Json<ProveResponse>, ApiError> {
    authenticate(&state, &req)?;

    if req.patients.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "patient list is empty"));
    }
    if success_rate(&req.patients).is_none() {
        return Err(err(StatusCode::BAD_REQUEST, "no patient received the drug"));
    }
    let n = req.patients.len();
    let patients = req.patients;

    let _slot = state.prover_slot.acquire().await.expect("semaphore open");
    println!("[prove] proving rate for {n} patients ...");

    // Proving blocks the CPU for seconds to minutes: keep it off the async runtime.
    let (receipt, prove_ms) = tokio::task::spawn_blocking(move || {
        let env = ExecutorEnv::builder()
            .write(&patients)
            .and_then(|b| b.build())
            .map_err(|e| e.to_string())?;
        let start = Instant::now();
        // Succinct = one constant-size STARK receipt, however many segments ran.
        let info = default_prover()
            .prove_with_opts(env, VTAAS_GUEST_ELF, &ProverOpts::succinct().with_dev_mode(false))
            .map_err(|e| e.to_string())?;
        Ok::<_, String>((info.receipt, start.elapsed().as_millis()))
    })
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("proving failed: {e}")))?;
    println!("[prove] proof generated in {prove_ms} ms");

    let (result, verify_ms) = verify_receipt(&receipt, method_id())
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    println!(
        "[prove] receipt verified against method ID in {verify_ms:.2} ms -> success_rate = {}%",
        result.success_rate
    );

    let receipt_bytes = bincode::serialize(&receipt)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(ProveResponse {
        verified: true,
        success_rate: result.success_rate,
        method_id: hex::encode(method_id().as_bytes()),
        receipt: B64.encode(receipt_bytes),
        prove_time_ms: prove_ms,
        verify_time_ms: verify_ms,
    }))
}

/// Public verification: anyone holding a receipt and the method ID can check it.
async fn verify(Json(req): Json<VerifyRequest>) -> Result<Json<VerifyResponse>, ApiError> {
    let ours = method_id();
    let expected = match req.method_id.as_deref().map(str::trim) {
        None | Some("") => ours,
        Some(s) => {
            let bytes = hex::decode(s.trim_start_matches("0x"))
                .map_err(|_| err(StatusCode::BAD_REQUEST, "method_id must be hex"))?;
            Digest::try_from(bytes.as_slice())
                .map_err(|_| err(StatusCode::BAD_REQUEST, "method_id must be 32 bytes"))?
        }
    };
    if expected != ours {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "method ID does not match this VTaaS guest program",
        ));
    }

    let bytes = B64
        .decode(req.receipt.trim())
        .map_err(|_| err(StatusCode::BAD_REQUEST, "receipt must be base64"))?;
    let receipt: Receipt = bincode::deserialize(&bytes)
        .map_err(|_| err(StatusCode::BAD_REQUEST, "receipt could not be decoded"))?;

    let (result, verify_ms) = tokio::task::spawn_blocking(move || verify_receipt(&receipt, expected))
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    println!("[verify] receipt verified in {verify_ms:.2} ms -> success_rate = {}%", result.success_rate);

    Ok(Json(VerifyResponse {
        verified: true,
        success_rate: result.success_rate,
        method_id: hex::encode(expected.as_bytes()),
        verify_time_ms: verify_ms,
    }))
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({
        "status": "ok",
        "method_id": hex::encode(method_id().as_bytes()),
        "dev_mode": VerifierContext::default().dev_mode() || ProverOpts::default().dev_mode(),
    }))
}

// ── Main ────────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv(); // optional local .env (git-ignored)
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    // Real proofs only. `disable-dev-mode` already compiles dev mode out; this
    // makes the guarantee visible and fails loudly if someone removes the feature.
    let env_dev_mode = std::env::var("RISC0_DEV_MODE")
        .is_ok_and(|v| !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false"));
    if env_dev_mode || ProverOpts::default().dev_mode() || VerifierContext::default().dev_mode() {
        eprintln!("RISC0_DEV_MODE is set: refusing to start, receipts would be fake. Unset it.");
        std::process::exit(1);
    }

    let institution_keys = load_institution_keys();
    if institution_keys.is_empty() {
        eprintln!("No institution keys configured. Set VTAAS_INSTITUTION_KEYS (see .env.example).");
        std::process::exit(1);
    }
    let max_signature_age_secs = std::env::var("VTAAS_SIGNATURE_MAX_AGE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1800);

    let state = Arc::new(AppState {
        institution_keys,
        max_signature_age_secs,
        prover_slot: Semaphore::new(1),
    });

    let app = Router::new()
        .route("/prove", post(prove))
        .route("/verify", post(verify))
        .route("/health", get(health))
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .layer(CorsLayer::permissive())
        .with_state(state.clone());

    let addr: SocketAddr = std::env::var("VTAAS_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:3000".into())
        .parse()
        .expect("VTAAS_ADDR must be host:port");

    println!("VTaaS host listening on http://{addr}");
    println!("  method ID : {}", hex::encode(method_id().as_bytes()));
    println!("  dev mode  : OFF (real proofs)");
    println!(
        "  prover    : {}",
        if cfg!(feature = "local-prover") { "in-process (local-prover feature)" } else { "r0vm (installed by `rzup install`)" }
    );
    println!("  institutions configured: {}", state.institution_keys.len());

    let listener = tokio::net::TcpListener::bind(addr).await.expect("bind");
    axum::serve(listener, app).await.expect("server");
}
