# Cryptography VTaaS

Verifiable Trust as a Service: prove a clinical-trial recovery rate with the RISC Zero zkVM, without revealing the patient records behind it.

A hospital sends its patient list to the server. The server runs a small Rust program (the *guest*) inside the RISC Zero zkVM. The guest computes the drug's success rate and writes **only that number** into the proof's public output (the *journal*). Anyone holding the receipt and the guest's *method ID* can check that the number really came from that exact program, without seeing a single patient record.

## What is computed

For a list of `{ id, received_drug, recovered }` records the guest:

1. counts the patients who **received the drug** (`treated`),
2. counts how many **of those** recovered (`treated_recovered`),
3. commits `success_rate = round(100 * treated_recovered / treated)` to the journal.

Patients who did not receive the drug are ignored. If nobody received the drug the guest refuses to produce a proof. The logic lives in `core/src/lib.rs` (`success_rate`) and has unit tests. Example: the frontend's sample cohort has 3 treated patients, 2 of whom recovered, so the proven rate is **67 %**.

## Project layout (standard RISC Zero template)

```
.
├── Cargo.toml            workspace
├── rust-toolchain.toml
├── core/                 shared types + the success-rate function (no_std)
├── methods/              builds the guest and exports VTAAS_GUEST_ELF / VTAAS_GUEST_ID
│   ├── build.rs          risc0_build::embed_methods()
│   └── guest/src/main.rs the program that runs inside the zkVM
├── host/src/main.rs      Axum + Tokio server: /prove, /verify, /health
├── vtaas_fixed.html      browser frontend (talks to the host on 127.0.0.1:3000)
└── .env.example          configuration template (copy to .env, never commit .env)
```

## Guarantees and how they are enforced

| Claim | Where it is enforced |
|---|---|
| Real proofs, never dev mode | The host depends on `risc0-zkvm` with the `disable-dev-mode` feature, so `RISC0_DEV_MODE` is compiled out. On startup it also refuses to run if `RISC0_DEV_MODE` is set, and verification rejects `InnerReceipt::Fake`. `GET /health` reports `"dev_mode": false`. |
| The result comes from this exact program | After proving, the host calls `receipt.verify(VTAAS_GUEST_ID)` and only then decodes the result from the journal. `POST /verify` does the same for any receipt someone hands in. |
| Verification time is measured | `receipt.verify` is timed with `Instant`, printed to the console and returned as `verify_time_ms`. Proving time is returned as `prove_time_ms`. Receipts are *succinct* (one constant-size STARK), so verification time doesn't grow with the number of patients. |
| No raw patient data in the output | The journal holds only `TrialResult { success_rate }`. The `/prove` response contains `verified`, `success_rate`, `method_id`, `receipt` and the two timings: no IDs, no flags, no counts. The server does not log records. |
| Only authorised institutions can submit | Each request carries `hex(HMAC-SHA256(key, "institution_id|role|timestamp"))`. Keys come from `VTAAS_INSTITUTION_KEYS` (environment / `.env`), never from source. The full tag is compared in constant time, signatures older than `VTAAS_SIGNATURE_MAX_AGE_SECS` are rejected, and only the `researcher` role may submit. |

## Prerequisites

1. Rust: <https://rustup.rs>
2. RISC Zero toolchain:
   ```bash
   curl -L https://risczero.com/install | bash
   rzup install
   ```

## Running

```bash
cp .env.example .env
# put real secrets in .env, one per institution:
openssl rand -hex 32

cargo run --release -p host
```

The server listens on `http://127.0.0.1:3000` and prints the method ID on startup.

By default the host hands proving to the `r0vm` binary that `rzup install` puts on your PATH (check with `r0vm --version`; it should be 3.0.x). This avoids compiling RISC Zero's prover from source, which on macOS requires full Xcode and its Metal toolchain. To prove inside the server process instead:

```bash
# macOS only: install Xcode from the App Store first, then
sudo xcode-select -s /Applications/Xcode.app/Contents/Developer
xcodebuild -downloadComponent MetalToolchain
cargo run --release -p host --features local-prover
```

Both modes produce the same real receipts, and the host verifies them the same way.

Then open `vtaas_fixed.html` in a browser, enter an institution ID and its key from `.env`, click **Sign & Authenticate Session**, load the sample cohort and click **Generate ZK Proof**. Proving takes from several seconds to a few minutes depending on your machine; the result panel shows the measured proving and verification times. The **Verify Receipt** tab sends the receipt to `/verify`.

## Measured results

Test run with the sample cohort (5 patients, 3 treated, 2 of them recovered) on a 2-vCPU Linux machine:

| Step | Time |
|---|---|
| Proving with `r0vm` (succinct receipt, CPU) | 82 s |
| Proving in-process (`--features local-prover`) | 133 s |
| `receipt.verify` against the method ID | ~50 ms |

Result: `success_rate = 67`. The receipt is about 220 KB and its journal is 4 bytes (one `u32`). Changing a byte of the seal, changing the rate in the journal, or giving a different method ID all made `/verify` return `422`. Proving is much faster on an Apple Silicon laptop with `--release`, and verification stays in the tens of milliseconds whatever the cohort size, so "sub-second verification" is measured, not assumed. Proving is *not* sub-second.

## API

### `POST /prove`

```json
{
  "patients": [ { "id": 101, "received_drug": true, "recovered": true } ],
  "institution_id": "HOSP-AIIMS-001",
  "role": "researcher",
  "timestamp": "2026-10-08T05:00:00.000Z",
  "signature": "<hex HMAC-SHA256(key, institution_id|role|timestamp)>"
}
```

Response:

```json
{
  "verified": true,
  "success_rate": 67,
  "method_id": "<64 hex chars>",
  "receipt": "<base64 bincode-encoded risc0_zkvm::Receipt>",
  "prove_time_ms": 41234,
  "verify_time_ms": 14.2
}
```

Errors: `401` bad/expired signature or unknown institution, `403` role not allowed, `400` empty list or no treated patients.

### `POST /verify`

```json
{ "receipt": "<base64 from /prove>", "method_id": "<hex, optional>" }
```

Returns `{ verified, success_rate, method_id, verify_time_ms }`, or `422` if the receipt is invalid or belongs to a different program.

### `GET /health`

Returns status, the method ID and `dev_mode` (always `false`).

## Tests

```bash
cargo test -p vtaas-core
```

## Limitations (it's a teaching prototype)

- The proof shows the rate was computed correctly by this program **from the input it was given**. It does not prove the input is the real trial data; for that the hospital would also need to commit to, or sign, the dataset.
- The server sees the raw records while proving. Privacy holds against *verifiers* (who only see the receipt), not against whoever runs the prover. Run the host inside the data owner's environment.
- The HMAC signs the session, not the patient payload, and there is no nonce store, so a captured signature can be replayed until it expires.
- The AES key in the frontend is a browser-only demo and isn't used by the prover.
- With very small cohorts, a percentage can itself reveal something about individuals.
