use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_INSTRUCTION_LEN: usize = 15;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionBytes(Vec<u8>);

impl InstructionBytes {
    pub fn new(bytes: Vec<u8>) -> Result<Self, ParseInstructionError> {
        if bytes.is_empty() {
            return Err(ParseInstructionError::Empty);
        }

        if bytes.len() > MAX_INSTRUCTION_LEN {
            return Err(ParseInstructionError::TooLong(bytes.len()));
        }

        Ok(Self(bytes))
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }
}

impl fmt::Display for InstructionBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for InstructionBytes {
    type Err = ParseInstructionError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut normalized = value.trim().replace([' ', '_'], "");
        if let Some(stripped) = normalized
            .strip_prefix("0x")
            .or_else(|| normalized.strip_prefix("0X"))
        {
            normalized = stripped.to_owned();
        }

        if normalized.is_empty() {
            return Err(ParseInstructionError::Empty);
        }

        if normalized.len() % 2 != 0 {
            return Err(ParseInstructionError::OddLength(normalized.len()));
        }

        let bytes = hex::decode(normalized).map_err(ParseInstructionError::InvalidHex)?;
        Self::new(bytes)
    }
}

#[derive(Debug, Error)]
pub enum ParseInstructionError {
    #[error("instruction bytes cannot be empty")]
    Empty,
    #[error("instruction bytes must contain an even number of hex characters, got {0}")]
    OddLength(usize),
    #[error(
        "instruction length {0} exceeds the x86 architectural maximum of {MAX_INSTRUCTION_LEN}"
    )]
    TooLong(usize),
    #[error("instruction bytes are not valid hexadecimal: {0}")]
    InvalidHex(hex::FromHexError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CandidateSource {
    Random,
    Replay,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodeResult {
    pub oracle: String,
    pub text: Option<String>,
    pub len: usize,
    pub is_known: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionStatus {
    DryRun,
    Unsupported { reason: String },
    Fault { signal: String },
    Retired { len: usize },
}

impl ExecutionStatus {
    pub fn short_label(&self) -> String {
        match self {
            Self::DryRun => "dry-run".to_owned(),
            Self::Unsupported { .. } => "unsupported".to_owned(),
            Self::Fault { signal } => format!("fault:{signal}"),
            Self::Retired { len } => format!("retired:{len}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AnomalyKind {
    UnknownInstruction,
    LengthMismatch,
    ExecutionFault,
    OracleDisagreement,
}

impl AnomalyKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UnknownInstruction => "unknown-instruction",
            Self::LengthMismatch => "length-mismatch",
            Self::ExecutionFault => "execution-fault",
            Self::OracleDisagreement => "oracle-disagreement",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanRecord {
    pub timestamp_unix_ms: u128,
    pub bitness: u32,
    pub source: CandidateSource,
    pub bytes: InstructionBytes,
    pub execution: ExecutionStatus,
    pub decodes: Vec<DecodeResult>,
    pub anomaly: Option<AnomalyKind>,
    pub notes: Vec<String>,
}

impl ScanRecord {
    pub fn new(
        bitness: u32,
        source: CandidateSource,
        bytes: InstructionBytes,
        execution: ExecutionStatus,
        decodes: Vec<DecodeResult>,
    ) -> Self {
        let (anomaly, notes) = classify_record(&decodes, &execution);
        Self {
            timestamp_unix_ms: now_unix_ms(),
            bitness,
            source,
            bytes,
            execution,
            decodes,
            anomaly,
            notes,
        }
    }

    pub fn primary_decode_text(&self) -> &str {
        self.decodes
            .iter()
            .find(|decode| decode.is_known)
            .and_then(|decode| decode.text.as_deref())
            .unwrap_or("(unknown)")
    }

    pub fn mnemonic_family(&self) -> String {
        classify_mnemonic_family(self.primary_decode_text())
    }

    pub fn summary_line(&self) -> String {
        let anomaly = self.anomaly.map(|kind| kind.as_str()).unwrap_or("none");

        format!(
            "decode=\"{}\" exec={} anomaly={anomaly}",
            self.primary_decode_text(),
            self.execution.short_label(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    pub total_records: usize,
    pub known_records: usize,
    pub unknown_records: usize,
    pub dry_run_records: usize,
    pub unsupported_records: usize,
    pub retired_records: usize,
    pub fault_records: usize,
    pub oracle_disagreement_records: usize,
    pub max_retired_len: usize,
    pub anomalies: BTreeMap<AnomalyKind, usize>,
    pub instruction_families: BTreeMap<String, usize>,
    pub oracle_known_counts: BTreeMap<String, usize>,
}

pub fn summarize_records(records: &[ScanRecord]) -> ScanSummary {
    let mut summary = ScanSummary {
        total_records: records.len(),
        known_records: 0,
        unknown_records: 0,
        dry_run_records: 0,
        unsupported_records: 0,
        retired_records: 0,
        fault_records: 0,
        oracle_disagreement_records: 0,
        max_retired_len: 0,
        anomalies: BTreeMap::new(),
        instruction_families: BTreeMap::new(),
        oracle_known_counts: BTreeMap::new(),
    };

    for record in records {
        if record.decodes.iter().any(|decode| decode.is_known) {
            summary.known_records += 1;
        } else {
            summary.unknown_records += 1;
        }

        match record.execution {
            ExecutionStatus::DryRun => summary.dry_run_records += 1,
            ExecutionStatus::Unsupported { .. } => summary.unsupported_records += 1,
            ExecutionStatus::Fault { .. } => summary.fault_records += 1,
            ExecutionStatus::Retired { len } => {
                summary.retired_records += 1;
                summary.max_retired_len = summary.max_retired_len.max(len);
            }
        }

        *summary
            .instruction_families
            .entry(record.mnemonic_family())
            .or_insert(0) += 1;

        for decode in &record.decodes {
            if decode.is_known {
                *summary
                    .oracle_known_counts
                    .entry(decode.oracle.clone())
                    .or_insert(0) += 1;
            }
        }

        if let Some(anomaly) = record.anomaly {
            *summary.anomalies.entry(anomaly).or_insert(0) += 1;
            if anomaly == AnomalyKind::OracleDisagreement {
                summary.oracle_disagreement_records += 1;
            }
        }
    }

    summary
}

fn classify_record(
    decodes: &[DecodeResult],
    execution: &ExecutionStatus,
) -> (Option<AnomalyKind>, Vec<String>) {
    let mut notes = Vec::new();
    let known_decodes: Vec<_> = decodes.iter().filter(|decode| decode.is_known).collect();

    if known_decodes.is_empty() {
        notes.push("All configured oracles marked this byte sequence as unknown.".to_owned());
    }

    let mut unique_lengths = known_decodes
        .iter()
        .map(|decode| decode.len)
        .collect::<Vec<_>>();
    unique_lengths.sort_unstable();
    unique_lengths.dedup();

    if unique_lengths.len() > 1 {
        notes.push("Configured oracles disagree about the decoded instruction length.".to_owned());
        return (Some(AnomalyKind::OracleDisagreement), notes);
    }

    match execution {
        ExecutionStatus::Retired { len } if known_decodes.is_empty() => {
            notes.push(
                "Execution retired bytes that the configured oracles did not decode.".to_owned(),
            );
            (Some(AnomalyKind::UnknownInstruction), notes)
        }
        ExecutionStatus::Retired { len } => {
            let expected_len = unique_lengths.first().copied().unwrap_or(0);
            if expected_len != *len {
                notes.push(format!(
                    "Execution retired {len} bytes but the oracle expected {expected_len}.",
                ));
                (Some(AnomalyKind::LengthMismatch), notes)
            } else {
                (None, notes)
            }
        }
        ExecutionStatus::Fault { signal } => {
            notes.push(format!("Execution faulted with signal {signal}."));
            (Some(AnomalyKind::ExecutionFault), notes)
        }
        ExecutionStatus::DryRun | ExecutionStatus::Unsupported { .. } => (None, notes),
    }
}

pub fn classify_mnemonic_family(text: &str) -> String {
    text.split_whitespace()
        .next()
        .filter(|token| !token.is_empty())
        .unwrap_or("(unknown)")
        .to_owned()
}

pub fn render_summary_markdown(summary: &ScanSummary, source_path: &str) -> String {
    let mut markdown = String::new();
    markdown.push_str("# Scan Summary\n\n");
    markdown.push_str(&format!("Source: `{source_path}`\n\n"));
    markdown.push_str("## Totals\n\n");
    markdown.push_str(&format!("- records: {}\n", summary.total_records));
    markdown.push_str(&format!("- known: {}\n", summary.known_records));
    markdown.push_str(&format!("- unknown: {}\n", summary.unknown_records));
    markdown.push_str(&format!("- dry-run: {}\n", summary.dry_run_records));
    markdown.push_str(&format!("- unsupported: {}\n", summary.unsupported_records));
    markdown.push_str(&format!("- retired: {}\n", summary.retired_records));
    markdown.push_str(&format!("- faults: {}\n", summary.fault_records));
    markdown.push_str(&format!(
        "- oracle disagreements: {}\n",
        summary.oracle_disagreement_records
    ));
    markdown.push_str(&format!(
        "- max retired length: {}\n\n",
        summary.max_retired_len
    ));

    markdown.push_str("## Oracle Coverage\n\n");
    if summary.oracle_known_counts.is_empty() {
        markdown.push_str("- none\n\n");
    } else {
        for (oracle, count) in &summary.oracle_known_counts {
            markdown.push_str(&format!("- {oracle}: {count}\n"));
        }
        markdown.push('\n');
    }

    markdown.push_str("## Anomalies\n\n");
    if summary.anomalies.is_empty() {
        markdown.push_str("- none\n\n");
    } else {
        for (kind, count) in &summary.anomalies {
            markdown.push_str(&format!("- {}: {}\n", kind.as_str(), count));
        }
        markdown.push('\n');
    }

    markdown.push_str("## Instruction Families\n\n");
    if summary.instruction_families.is_empty() {
        markdown.push_str("- none\n");
    } else {
        for (family, count) in &summary.instruction_families {
            markdown.push_str(&format!("- {family}: {count}\n"));
        }
    }

    markdown
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_with_optional_prefix_and_spacing() {
        let bytes: InstructionBytes = "0f 0b".parse().expect("bytes should parse");
        assert_eq!(bytes.as_slice(), &[0x0f, 0x0b]);
        assert_eq!(bytes.to_string(), "0f0b");
    }

    #[test]
    fn rejects_too_long_instruction_bytes() {
        let too_long = vec![0x90; MAX_INSTRUCTION_LEN + 1];
        let error = InstructionBytes::new(too_long).expect_err("bytes should be rejected");
        assert!(matches!(error, ParseInstructionError::TooLong(_)));
    }

    #[test]
    fn flags_length_mismatch_when_execution_disagrees() {
        let record = ScanRecord::new(
            64,
            CandidateSource::Replay,
            "90".parse().expect("instruction should parse"),
            ExecutionStatus::Retired { len: 2 },
            vec![DecodeResult {
                oracle: "iced-x86".to_owned(),
                text: Some("nop".to_owned()),
                len: 1,
                is_known: true,
            }],
        );

        assert_eq!(record.anomaly, Some(AnomalyKind::LengthMismatch));
    }

    #[test]
    fn extracts_instruction_family_from_primary_decode() {
        let record = ScanRecord::new(
            64,
            CandidateSource::Replay,
            "0f0b".parse().expect("instruction should parse"),
            ExecutionStatus::DryRun,
            vec![DecodeResult {
                oracle: "iced-x86".to_owned(),
                text: Some("ud2".to_owned()),
                len: 2,
                is_known: true,
            }],
        );

        assert_eq!(record.mnemonic_family(), "ud2");
    }
}
