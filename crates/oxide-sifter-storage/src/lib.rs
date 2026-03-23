use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use oxide_sifter_core::ScanRecord;

pub struct JsonlRecorder {
    path: PathBuf,
    writer: BufWriter<File>,
}

impl JsonlRecorder {
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create parent directories for {}", path.display())
            })?;
        }

        let file =
            File::create(&path).with_context(|| format!("failed to create {}", path.display()))?;

        Ok(Self {
            path,
            writer: BufWriter::new(file),
        })
    }

    pub fn append(&mut self, record: &ScanRecord) -> Result<()> {
        serde_json::to_writer(&mut self.writer, record)
            .with_context(|| format!("failed to serialize record into {}", self.path.display()))?;
        self.writer
            .write_all(b"\n")
            .with_context(|| format!("failed to write newline into {}", self.path.display()))?;
        self.writer
            .flush()
            .with_context(|| format!("failed to flush {}", self.path.display()))?;
        Ok(())
    }
}

pub fn load_records(path: impl AsRef<Path>) -> Result<Vec<ScanRecord>> {
    let path = path.as_ref();
    let file = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let reader = BufReader::new(file);

    reader
        .lines()
        .enumerate()
        .filter_map(|(line_number, line)| match line {
            Ok(line) if line.trim().is_empty() => None,
            Ok(line) => Some((line_number + 1, Ok(line))),
            Err(error) => Some((line_number + 1, Err(error))),
        })
        .map(|(line_number, line)| -> Result<ScanRecord> {
            let line = line.with_context(|| {
                format!("failed to read line {line_number} from {}", path.display())
            })?;
            serde_json::from_str(&line).with_context(|| {
                format!(
                    "failed to parse JSONL record at {}:{}",
                    path.display(),
                    line_number
                )
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxide_sifter_core::{CandidateSource, DecodeResult, ExecutionStatus, InstructionBytes};
    use tempfile::tempdir;

    #[test]
    fn writes_and_loads_jsonl_records() {
        let temp_dir = tempdir().expect("temp dir should exist");
        let path = temp_dir.path().join("run.jsonl");

        let mut recorder = JsonlRecorder::create(&path).expect("recorder should build");
        let record = ScanRecord::new(
            64,
            CandidateSource::Replay,
            InstructionBytes::new(vec![0x90]).expect("bytes should build"),
            ExecutionStatus::DryRun,
            vec![DecodeResult {
                oracle: "iced-x86".to_owned(),
                text: Some("nop".to_owned()),
                len: 1,
                is_known: true,
            }],
        );

        recorder.append(&record).expect("record should write");
        let loaded = load_records(&path).expect("records should load");

        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].bytes, record.bytes);
    }
}
