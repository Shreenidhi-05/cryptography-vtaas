//! Guest program: runs inside the RISC Zero zkVM.
//!
//! Private input : the full patient list.
//! Public output : ONLY the success rate, written to the journal.
use risc0_zkvm::guest::env;
use vtaas_core::{success_rate, PatientRecord, TrialResult};

fn main() {
    let patients: Vec<PatientRecord> = env::read();

    // If nobody received the drug there is no rate to prove; panicking here
    // means no valid proof can be produced for that input.
    let rate = success_rate(&patients).expect("no patients received the drug");

    // Commit only the aggregate. No IDs, no per-patient flags, no counts.
    env::commit(&TrialResult { success_rate: rate });
}
