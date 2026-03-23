use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use oxide_sifter_core::{
    CandidateSource, InstructionBytes, ScanRecord, render_summary_markdown, summarize_records,
};
use oxide_sifter_executor::{ExecutionMode, Executor, build_executor};
use oxide_sifter_generator::{CandidateGenerator, RandomGenerator};
use oxide_sifter_oracle::{decode_all, default_oracles};
use oxide_sifter_storage::{JsonlRecorder, load_records};

#[derive(Parser, Debug)]
#[command(
    author,
    version,
    about = "A modern Rust x86 instruction anomaly scanner inspired by sandsifter."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    Scan(ScanArgs),
    Replay(ReplayArgs),
    ReplayFixtures(ReplayFixturesArgs),
    Summarize(SummarizeArgs),
    Benchmark(BenchmarkArgs),
}

#[derive(Args, Debug)]
struct ScanArgs {
    #[arg(long, default_value_t = 64)]
    bitness: u32,
    #[arg(long, default_value_t = 100)]
    count: usize,
    #[arg(long, default_value_t = 15)]
    max_len: usize,
    #[arg(long, default_value_t = 7)]
    seed: u64,
    #[arg(long, value_enum, default_value_t = ExecutionModeArg::DryRun)]
    exec: ExecutionModeArg,
    #[arg(long, default_value = "data/runs/latest.jsonl")]
    output: PathBuf,
}

#[derive(Args, Debug)]
struct ReplayArgs {
    #[arg(long, default_value_t = 64)]
    bitness: u32,
    #[arg(long, value_enum, default_value_t = ExecutionModeArg::DryRun)]
    exec: ExecutionModeArg,
    #[arg(long)]
    output: Option<PathBuf>,
    bytes: InstructionBytes,
}

#[derive(Args, Debug)]
struct SummarizeArgs {
    #[arg(long, value_enum, default_value_t = SummaryFormatArg::Text)]
    format: SummaryFormatArg,
    #[arg(long)]
    output: Option<PathBuf>,
    path: PathBuf,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExecutionModeArg {
    DryRun,
    Host,
}

#[derive(Args, Debug)]
struct ReplayFixturesArgs {
    #[arg(long, default_value_t = 64)]
    bitness: u32,
    #[arg(long, value_enum, default_value_t = ExecutionModeArg::DryRun)]
    exec: ExecutionModeArg,
    #[arg(long, default_value = "data/samples/replay-fixtures.jsonl")]
    output: PathBuf,
}

#[derive(Args, Debug)]
struct BenchmarkArgs {
    #[arg(long, default_value_t = 64)]
    bitness: u32,
    #[arg(long, default_value_t = 50_000)]
    count: usize,
    #[arg(long, default_value_t = 15)]
    max_len: usize,
    #[arg(long, default_value_t = 7)]
    seed: u64,
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SummaryFormatArg {
    Text,
    Markdown,
    Json,
}

impl From<ExecutionModeArg> for ExecutionMode {
    fn from(value: ExecutionModeArg) -> Self {
        match value {
            ExecutionModeArg::DryRun => ExecutionMode::DryRun,
            ExecutionModeArg::Host => ExecutionMode::Host,
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Scan(args) => run_scan(args),
        Command::Replay(args) => run_replay(args),
        Command::ReplayFixtures(args) => run_replay_fixtures(args),
        Command::Summarize(args) => run_summarize(args),
        Command::Benchmark(args) => run_benchmark(args),
    }
}

fn run_scan(args: ScanArgs) -> Result<()> {
    validate_bitness(args.bitness)?;
    validate_exec_mode(args.exec, args.bitness)?;

    let mut generator = RandomGenerator::new(args.seed, args.max_len)
        .context("failed to initialize random candidate generator")?;
    let mut recorder = JsonlRecorder::create(&args.output)?;
    let oracles = default_oracles(args.bitness);
    let executor = build_executor(args.exec.into());

    for index in 0..args.count {
        let bytes = generator.next_candidate()?;
        let record = analyze_candidate(
            args.bitness,
            CandidateSource::Random,
            bytes,
            executor.as_ref(),
            &oracles,
        )?;
        println!("{index:>6} {} {}", record.bytes, record.summary_line());
        recorder.append(&record)?;
    }

    println!("wrote {} records to {}", args.count, args.output.display());
    Ok(())
}

fn run_replay(args: ReplayArgs) -> Result<()> {
    validate_bitness(args.bitness)?;
    validate_exec_mode(args.exec, args.bitness)?;

    let oracles = default_oracles(args.bitness);
    let executor = build_executor(args.exec.into());
    let record = analyze_candidate(
        args.bitness,
        CandidateSource::Replay,
        args.bytes,
        executor.as_ref(),
        &oracles,
    )?;

    println!("{} {}", record.bytes, record.summary_line());
    for note in &record.notes {
        println!("note: {note}");
    }

    if let Some(path) = args.output {
        let mut recorder = JsonlRecorder::create(&path)?;
        recorder.append(&record)?;
        println!("wrote replay record to {}", path.display());
    }

    Ok(())
}

fn run_replay_fixtures(args: ReplayFixturesArgs) -> Result<()> {
    validate_bitness(args.bitness)?;
    validate_exec_mode(args.exec, args.bitness)?;

    let fixtures = default_fixture_cases();
    let oracles = default_oracles(args.bitness);
    let executor = build_executor(args.exec.into());
    let mut recorder = JsonlRecorder::create(&args.output)?;

    for fixture in fixtures {
        let record = analyze_candidate(
            args.bitness,
            CandidateSource::Replay,
            fixture
                .bytes
                .parse()
                .context("fixture bytes should parse")?,
            executor.as_ref(),
            &oracles,
        )?;

        println!(
            "{:<12} {} {}",
            fixture.name,
            record.bytes,
            record.summary_line()
        );
        recorder.append(&record)?;
    }

    println!("wrote fixture records to {}", args.output.display());
    Ok(())
}

fn run_summarize(args: SummarizeArgs) -> Result<()> {
    let records = load_records(&args.path)?;
    let summary = summarize_records(&records);
    let rendered = render_summary(&summary, &args.path, args.format)?;

    if let Some(output) = args.output {
        write_string(&output, &rendered)?;
        println!("wrote summary to {}", output.display());
    } else {
        print!("{rendered}");
    }

    Ok(())
}

fn run_benchmark(args: BenchmarkArgs) -> Result<()> {
    validate_bitness(args.bitness)?;

    let mut generator = RandomGenerator::new(args.seed, args.max_len)
        .context("failed to initialize random candidate generator")?;
    let oracles = default_oracles(args.bitness);
    let executor = build_executor(ExecutionMode::DryRun);

    let start = Instant::now();
    let mut records = Vec::with_capacity(args.count);
    for _ in 0..args.count {
        let bytes = generator.next_candidate()?;
        records.push(analyze_candidate(
            args.bitness,
            CandidateSource::Random,
            bytes,
            executor.as_ref(),
            &oracles,
        )?);
    }
    let elapsed = start.elapsed();
    let summary = summarize_records(&records);
    let throughput = if elapsed.as_secs_f64() > 0.0 {
        args.count as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };

    let report = format!(
        "# Benchmark Results\n\n\
Date: 2026-03-23\n\
Host: `{os}/{arch}`\n\
Bitness: `{bitness}`\n\
Oracle count: `{oracle_count}`\n\
Iterations: `{count}`\n\
Seed: `{seed}`\n\
Elapsed: `{elapsed:.3}s`\n\
Throughput: `{throughput:.0} candidates/sec`\n\n\
## Scan Summary Snapshot\n\n\
- records: {records}\n\
- known: {known}\n\
- unknown: {unknown}\n\
- oracle disagreements: {disagreements}\n\
- top family sample size: {family_count}\n",
        os = std::env::consts::OS,
        arch = std::env::consts::ARCH,
        bitness = args.bitness,
        oracle_count = oracles.len(),
        count = args.count,
        seed = args.seed,
        elapsed = elapsed.as_secs_f64(),
        throughput = throughput,
        records = summary.total_records,
        known = summary.known_records,
        unknown = summary.unknown_records,
        disagreements = summary.oracle_disagreement_records,
        family_count = summary.instruction_families.len(),
    );

    if let Some(output) = args.output {
        write_string(&output, &report)?;
        println!("wrote benchmark report to {}", output.display());
    } else {
        print!("{report}");
    }

    Ok(())
}

fn analyze_candidate(
    bitness: u32,
    source: CandidateSource,
    bytes: InstructionBytes,
    executor: &dyn Executor,
    oracles: &[Box<dyn oxide_sifter_oracle::Oracle>],
) -> Result<ScanRecord> {
    let decodes = decode_all(oracles, &bytes);
    let execution = executor
        .observe(&bytes)
        .context("failed to observe candidate execution")?;

    Ok(ScanRecord::new(bitness, source, bytes, execution, decodes))
}

fn validate_bitness(bitness: u32) -> Result<()> {
    if matches!(bitness, 16 | 32 | 64) {
        Ok(())
    } else {
        anyhow::bail!("unsupported bitness {bitness}; expected 16, 32, or 64");
    }
}

fn validate_exec_mode(exec: ExecutionModeArg, bitness: u32) -> Result<()> {
    if matches!(exec, ExecutionModeArg::Host) && bitness != 64 {
        anyhow::bail!("host execution currently supports only 64-bit mode");
    }

    Ok(())
}

fn render_summary(
    summary: &oxide_sifter_core::ScanSummary,
    source_path: &std::path::Path,
    format: SummaryFormatArg,
) -> Result<String> {
    match format {
        SummaryFormatArg::Text => Ok(render_summary_text(summary)),
        SummaryFormatArg::Markdown => Ok(render_summary_markdown(
            summary,
            &source_path.display().to_string(),
        )),
        SummaryFormatArg::Json => {
            serde_json::to_string_pretty(summary).context("failed to serialize summary as JSON")
        }
    }
}

fn render_summary_text(summary: &oxide_sifter_core::ScanSummary) -> String {
    let mut output = String::new();
    output.push_str(&format!("records: {}\n", summary.total_records));
    output.push_str(&format!("known: {}\n", summary.known_records));
    output.push_str(&format!("unknown: {}\n", summary.unknown_records));
    output.push_str(&format!("dry-run: {}\n", summary.dry_run_records));
    output.push_str(&format!("unsupported: {}\n", summary.unsupported_records));
    output.push_str(&format!("retired: {}\n", summary.retired_records));
    output.push_str(&format!("faults: {}\n", summary.fault_records));
    output.push_str(&format!(
        "oracle-disagreements: {}\n",
        summary.oracle_disagreement_records
    ));

    output.push_str("oracle-coverage:\n");
    if summary.oracle_known_counts.is_empty() {
        output.push_str("  none\n");
    } else {
        for (oracle, count) in &summary.oracle_known_counts {
            output.push_str(&format!("  {oracle}: {count}\n"));
        }
    }

    output.push_str("anomalies:\n");
    if summary.anomalies.is_empty() {
        output.push_str("  none\n");
    } else {
        for (kind, count) in &summary.anomalies {
            output.push_str(&format!("  {}: {}\n", kind.as_str(), count));
        }
    }

    output.push_str("instruction-families:\n");
    if summary.instruction_families.is_empty() {
        output.push_str("  none\n");
    } else {
        for (family, count) in &summary.instruction_families {
            output.push_str(&format!("  {family}: {count}\n"));
        }
    }

    output
}

fn write_string(path: &std::path::Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }

    fs::write(path, content).with_context(|| format!("failed to write {}", path.display()))
}

struct FixtureCase {
    name: &'static str,
    bytes: &'static str,
}

fn default_fixture_cases() -> &'static [FixtureCase] {
    &[
        FixtureCase {
            name: "nop",
            bytes: "90",
        },
        FixtureCase {
            name: "ud2",
            bytes: "0f0b",
        },
        FixtureCase {
            name: "xchg-eax",
            bytes: "91",
        },
        FixtureCase {
            name: "syscall",
            bytes: "0f05",
        },
        FixtureCase {
            name: "hlt",
            bytes: "f4",
        },
        FixtureCase {
            name: "int3",
            bytes: "cc",
        },
    ]
}
