//! Types and logic shared by the host (server) and the guest (zkVM program).
#![no_std]

use serde::{Deserialize, Serialize};

/// One patient row. This is the PRIVATE input: it is sent to the guest but
/// never written to the journal or returned by the API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatientRecord {
    pub id: u32,
    pub received_drug: bool,
    pub recovered: bool,
}

/// The only thing the guest commits to the journal (the PUBLIC output).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrialResult {
    /// Recovery rate among patients who received the drug, in percent (0..=100),
    /// rounded to the nearest whole percent.
    pub success_rate: u32,
}

/// Counts patients who got the drug, counts how many of those recovered and
/// returns the percentage. Returns `None` if nobody received the drug.
pub fn success_rate(patients: &[PatientRecord]) -> Option<u32> {
    let mut treated: u64 = 0;
    let mut treated_recovered: u64 = 0;
    for p in patients {
        if p.received_drug {
            treated += 1;
            if p.recovered {
                treated_recovered += 1;
            }
        }
    }
    if treated == 0 {
        return None;
    }
    // Integer arithmetic, round half up: no floating point inside the zkVM.
    Some(((treated_recovered * 100 + treated / 2) / treated) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(id: u32, d: bool, r: bool) -> PatientRecord {
        PatientRecord { id, received_drug: d, recovered: r }
    }

    #[test]
    fn counts_only_treated_patients() {
        // Sample cohort from the frontend: 3 treated, 2 of them recovered.
        // Control patient 104 recovered but must NOT be counted.
        let cohort = [
            p(101, true, true),
            p(102, true, true),
            p(103, true, false),
            p(104, false, true),
            p(105, false, false),
        ];
        assert_eq!(success_rate(&cohort), Some(67));
    }

    #[test]
    fn no_treated_patients() {
        assert_eq!(success_rate(&[p(1, false, true)]), None);
        assert_eq!(success_rate(&[]), None);
    }

    #[test]
    fn edges() {
        assert_eq!(success_rate(&[p(1, true, true)]), Some(100));
        assert_eq!(success_rate(&[p(1, true, false)]), Some(0));
        assert_eq!(success_rate(&[p(1, true, true), p(2, true, false)]), Some(50));
    }
}
