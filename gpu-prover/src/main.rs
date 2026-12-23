//! Makes and checks the receipt of a ConfidentialMPTMigrate, with RISC Zero's prover in this process: on an NVIDIA GPU
//! when built with `--features cuda`, else on the processor.
//!
//! ```text
//! migrate-prove-gpu image-id
//! migrate-prove-gpu cycles <input>                 runs the program without proving it
//! migrate-prove-gpu prove  <input> <out> [<po2>]   segments of at most 2^po2 cycles (smaller: less card memory)
//! migrate-prove-gpu verify <receipt>               checks it, then a copy with one bit changed, which must fail
//! ```
//!
//! Each command prints one JSON object. The input is the 31,925 bytes that `pq_referee migrate-witness` writes; it holds
//! secrets, so it is never printed.
use anyhow::{Context, Result, bail, ensure};
use migrate_methods::{MIGRATE_GUEST_ELF, MIGRATE_GUEST_ID};
use risc0_zkvm::{ExecutorEnv, ProverOpts, Receipt, default_executor, default_prover, sha::Digest};
use std::{fs, time::Instant};

const INPUT_BYTES: usize = 31_925;
const RECEIPT_BYTES: usize = 223_290;
const BACKEND: &str = if cfg!(feature = "cuda") { "cuda" } else { "processor" };

fn input(path: &str) -> Result<Vec<u8>> {
    let bytes = fs::read(path).context("the input")?;
    ensure!(bytes.len() == INPUT_BYTES, "the input is {} bytes, not {INPUT_BYTES}", bytes.len());
    Ok(bytes)
}

/// The receipt in `bytes`, if it is a whole one and proves this program's run.
fn check(bytes: &[u8]) -> Result<Receipt> {
    ensure!(bytes.len() == RECEIPT_BYTES, "the receipt is {} bytes, not {RECEIPT_BYTES}", bytes.len());
    let receipt: Receipt = bincode::deserialize(bytes)?;
    receipt.verify(MIGRATE_GUEST_ID)?;
    Ok(receipt)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["image-id"] => println!("{}", Digest::from(MIGRATE_GUEST_ID)),
        ["cycles", from] => {
            let bytes = input(from)?;
            let env = ExecutorEnv::builder().write_slice(&bytes).build()?;
            let run = default_executor().execute(env, MIGRATE_GUEST_ELF)?;
            let total: u64 = run.segments.iter().map(|s| 1u64 << s.po2).sum();
            println!(r#"{{"segments":{},"cycles":{total}}}"#, run.segments.len());
        }
        ["prove", from, to] => prove(from, to, None)?,
        ["prove", from, to, po2] => prove(from, to, Some(po2.parse().context("po2")?))?,
        ["verify", from] => {
            let bytes = fs::read(from).context("the receipt")?;
            let start = Instant::now();
            check(&bytes)?;
            let ms = start.elapsed().as_secs_f64() * 1e3;
            let mut bad = bytes;
            let middle = bad.len() / 2;
            bad[middle] ^= 1;
            ensure!(check(&bad).is_err(), "a receipt with one bit changed was accepted");
            println!(r#"{{"valid":true,"changed_copy_refused":true,"verify_ms":{ms:.1}}}"#);
        }
        _ => bail!("usage: image-id | cycles <input> | prove <input> <out> [<po2>] | verify <receipt>"),
    }
    Ok(())
}

fn prove(from: &str, to: &str, po2: Option<u32>) -> Result<()> {
    let bytes = input(from)?;
    let mut env = ExecutorEnv::builder();
    env.write_slice(&bytes);
    if let Some(po2) = po2 {
        env.segment_limit_po2(po2);
    }
    let env = env.build()?;
    let start = Instant::now();
    let done = default_prover().prove_with_opts(env, MIGRATE_GUEST_ELF, &ProverOpts::succinct())?;
    let seconds = start.elapsed().as_secs_f64();
    let out = bincode::serialize(&done.receipt)?;
    check(&out)?;
    fs::write(to, &out)?;
    println!(
        r#"{{"backend":"{BACKEND}","seconds":{seconds:.1},"segments":{},"cycles":{},"receipt_bytes":{}}}"#,
        done.stats.segments,
        done.stats.total_cycles,
        out.len()
    );
    Ok(())
}
