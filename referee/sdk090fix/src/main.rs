//! The live proof of the SDK's 0.9.x fix that gives a `Batch`'s inner
//! transactions the `NetworkID` (2026-12-09; ../sdk-090fix-2026-12-09.md).
//!
//! Two funded secp256k1 accounts pay each other in one `Batch` (all or
//! nothing; the second approves it with a `BatchSigner`). The batch is filled
//! by `autofill` of the SDK this program is compiled against, signed with it
//! and submitted to a standalone `xrpld` on 127.0.0.1. If `autofill` left the
//! inner transactions without the outer `NetworkID`, the same kind of batch is
//! filled again, given it by hand (what a 0.9.0 user had to do), and submitted
//! too. Signing with a weak Ed25519 key is tried as well; nothing of that is
//! submitted. Every submission, with the outcome expected before the run and
//! the one `xrpld` gave (read back with `tx` over every ledger of the run),
//! goes into a record in the format of the SDK's end-to-end records, which the
//! lab's `tx-log/build_log.py` reads.
//!
//! The same code is built twice: against the released `halcyon-xrpl-sdk`
//! 0.9.0 from crates.io (Cargo.toml as committed), and against the fix branch
//! (the SDK patched to its checkout). Only the SDK differs.
//!
//! Environment (every one required but `LABEL`):
//!   XRPLD_URL     the standalone xrpld's admin JSON-RPC: http://127.0.0.1:<port> (nothing else is accepted)
//!   RECORD        the record to write (JSON; refused if it exists)
//!   SDK           which SDK this binary was built against, in words (into the record)
//!   SEED_BYTE     the two accounts' seeds: 16 bytes of SEED_BYTE, and of SEED_BYTE + 1 (hex)
//!   EXPECT_BATCH  the result expected for the batch as autofill fills it (written before the run)
//!   EXPECT_WEAK   `refused` or `signed`: what the SDK is expected to do with a weak Ed25519 key
//!   LABEL         the record's label
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xrpl_sdk::models::{BatchFlags, Payment};
use xrpl_sdk::xrpl_core::hashes::transaction_id;
use xrpl_sdk::{
    batch, decode_transaction_binary, encode_transaction_json, sign_and_submit,
    sign_for_multisigning, sign_transaction, verify_transaction, Amount, Client, ClientError,
    CoreError, KeyType, Keypair, LedgerIndex, Seed, SigningKey, Transport, TransportFuture, Wallet,
    XrplHttpClient,
};

/// The standalone genesis account's seed (a public test vector).
const GENESIS_SEED: &str = "snoPBrXtMeMyMHUVTgbuqAfg1SUTb";
const FUNDING: u64 = 1_000_000_000;
const NOT_IN_LEDGER: &str = "not in a validated ledger";
const TEST: &str = "batch_inner_network_id";

/// What the next submission is for, written into the record.
#[derive(Debug, Clone)]
struct Note {
    step: String,
    intent: String,
    signed_by: String,
    expected_prelim: String,
    expected_final: String,
}

/// One `submit` request and the server's answer.
#[derive(Debug, Clone)]
struct Submission {
    note: Option<Note>,
    params: Value,
    answer: Result<Value, String>,
    unix_time: u64,
}

/// The server, through a transport that keeps every submission.
#[derive(Clone)]
struct Node {
    http: XrplHttpClient,
    log: Arc<Mutex<Vec<Submission>>>,
    next: Arc<Mutex<Option<Note>>>,
}

impl Transport for Node {
    fn send_raw<'a>(&'a self, method: &'a str, params: Value) -> TransportFuture<'a> {
        Box::pin(async move {
            let answer = self.http.send_raw(method, params.clone()).await;
            if method == "submit" || method == "submit_multisigned" {
                let note = self.next.lock().unwrap().take();
                // An RPC error is kept as xrpld sent it.
                let kept = match &answer {
                    Ok(answer) => Ok(answer.clone()),
                    Err(ClientError::RpcError { response, .. }) => Ok((**response).clone()),
                    Err(e) => Err(e.to_string()),
                };
                self.log.lock().unwrap().push(Submission {
                    note,
                    params,
                    answer: kept,
                    unix_time: now(),
                });
            }
            answer
        })
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

/// A key that reports a weak Ed25519 public key and signs with R = the base
/// point, S = 1: a signature of every message for the identity point, made
/// without any secret.
struct WeakEd25519([u8; 33]);

impl SigningKey for WeakEd25519 {
    fn public_key(&self) -> &[u8] {
        &self.0
    }

    fn sign_signing_data(&self, _: &[u8]) -> Result<Vec<u8>, CoreError> {
        let mut signature =
            hex::decode("5866666666666666666666666666666666666666666666666666666666666666")
                .unwrap();
        signature.push(1);
        signature.resize(64, 0);
        Ok(signature)
    }
}

/// A transaction's `NetworkID`, or `"absent"`.
fn network_id_of(tx: &Value) -> Value {
    tx.get("NetworkID").cloned().unwrap_or(json!("absent"))
}

/// Each inner transaction's `NetworkID`, or `"absent"`.
fn inner_network_ids(tx: &Value) -> Vec<Value> {
    tx["RawTransactions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| network_id_of(&w["RawTransaction"]))
        .collect()
}

struct Run {
    url: String,
    node: Node,
    sdk: String,
    network_id: u32,
    base_fee: u64,
    build_version: String,
    amendments_on: Vec<String>,
    first_ledger: u32,
    genesis: Wallet,
    checks: Vec<Value>,
}

impl Run {
    fn note(&self, step: &str, intent: &str, signed_by: &str, prelim: &str, final_result: &str) {
        *self.node.next.lock().unwrap() = Some(Note {
            step: step.into(),
            intent: intent.into(),
            signed_by: signed_by.into(),
            expected_prelim: prelim.into(),
            expected_final: final_result.into(),
        });
    }

    fn check(&mut self, what: &str, result: Value) {
        eprintln!("check: {what}: {result}");
        self.checks
            .push(json!({"check": what, "result": result, "test": TEST}));
    }

    /// Fund `address` from the genesis account (`sign_and_submit`: autofill,
    /// sign, submit and wait).
    async fn fund(&self, address: &str, role: &str) {
        let pay = Payment::new(
            self.genesis.classic_address(),
            address,
            Amount::Xrp(FUNDING),
        );
        self.note(
            "fund",
            &format!("genesis funds {role} ({address})"),
            &format!(
                "our SDK ({}) sign_and_submit, the standalone genesis account (secp256k1)",
                self.sdk
            ),
            "tesSUCCESS",
            "tesSUCCESS",
        );
        sign_and_submit(&self.node, &pay, &self.genesis)
            .await
            .unwrap();
    }

    /// A `Batch` in which `outer` pays `other` `drops` and `other` pays half
    /// of it back, filled by `autofill`. Not yet signed.
    async fn filled_batch(&self, outer: &Keypair, other: &Keypair, drops: u64) -> Value {
        let (a, b) = (outer.classic_address(), other.classic_address());
        let inner = |from: &str, to: &str, amount: u64| {
            json!({"RawTransaction": {"TransactionType": "Payment", "Account": from,
                "Destination": to, "Amount": amount.to_string()}})
        };
        let mut tx = json!({"TransactionType": "Batch", "Account": a,
            "Flags": u32::from(BatchFlags::ALL_OR_NOTHING),
            "RawTransactions": [inner(&a, &b, drops), inner(&b, &a, drops / 2)]});
        self.node.autofill(&mut tx).await.unwrap();
        tx
    }

    /// `tx` with `other`'s `BatchSigner` and `outer`'s signature, as a blob.
    fn signed_blob(tx: &Value, outer: &Keypair, other: &Keypair) -> (Value, String) {
        let mut tx = tx.clone();
        let signer = batch::sign_batch(&tx, other).unwrap();
        batch::add_batch_signers(&mut tx, vec![signer]).unwrap();
        let signed = sign_transaction(&tx, outer).unwrap();
        let blob = hex::encode_upper(encode_transaction_json(&signed).unwrap());
        (signed, blob)
    }

    /// `submit` of `blob`, whatever the answer.
    async fn submit(&self, blob: &str) -> Value {
        match self
            .node
            .raw_request("submit", json!({ "tx_blob": blob }))
            .await
        {
            Ok(answer) => answer,
            Err(ClientError::RpcError { response, .. }) => *response,
            Err(e) => panic!("{e}"),
        }
    }

    /// Wait until `hash` is in a validated ledger (or give up after 20 s).
    async fn wait_validated(&self, hash: &str) -> Option<u32> {
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if let Ok(r) = self.node.tx(hash).await {
                if r.validated == Some(true) {
                    return r.ledger_index;
                }
            }
        }
        None
    }

    /// Each account's `Sequence` and balance in the validated ledger.
    async fn accounts(&self, accounts: &[(&str, String)]) -> Value {
        let mut out = Map::new();
        for (role, address) in accounts {
            let info = self
                .node
                .account_info(address, LedgerIndex::Validated)
                .await
                .unwrap();
            let balance = match info.account_data.balance {
                Amount::Xrp(drops) => json!(drops.to_string()),
                other => json!(other.to_string()),
            };
            out.insert(
                (*role).to_string(),
                json!({"address": address, "Sequence": info.account_data.sequence,
                    "Balance": balance}),
            );
        }
        Value::Object(out)
    }

    /// Each inner transaction of `signed`: its ID and what `tx` says of it.
    async fn inner_outcomes(&self, signed: &Value, last: u32) -> Vec<Value> {
        let mut out = Vec::new();
        for id in batch::inner_transaction_ids(signed).unwrap() {
            let id = id.to_string();
            let found = self
                .node
                .raw_request(
                    "tx",
                    json!({"transaction": id, "min_ledger": self.first_ledger, "max_ledger": last}),
                )
                .await;
            out.push(match found {
                Ok(t) if t["validated"] == true => json!({"id": id,
                    "result": t["meta"]["TransactionResult"], "ledger_index": t["ledger_index"]}),
                Ok(t) => json!({"id": id, "result": NOT_IN_LEDGER,
                    "tx": format!("validated {}, ledger_index {}", t["validated"], t["ledger_index"])}),
                Err(e) => json!({"id": id, "result": NOT_IN_LEDGER, "tx": e.to_string()}),
            });
        }
        out
    }

    /// The record of submission `n` as the submission itself says.
    fn row_of(n: usize, s: &Submission) -> Value {
        let answer = s.answer.clone().unwrap_or_else(|e| json!({ "error": e }));
        let blob = s.params["tx_blob"]
            .as_str()
            .unwrap_or_default()
            .to_uppercase();
        let (hash, tx_type) = match hex::decode(&blob) {
            Ok(bytes) if !bytes.is_empty() => (
                transaction_id(&bytes).to_string(),
                decode_transaction_binary(&bytes)
                    .map(|t| t["TransactionType"].clone())
                    .unwrap_or(Value::Null),
            ),
            _ => (String::new(), Value::Null),
        };
        let text = |names: &[&str]| {
            names
                .iter()
                .find_map(|n| answer[*n].as_str().filter(|t| !t.is_empty()))
                .unwrap_or_default()
                .to_string()
        };
        let mut row = json!({
            "id": format!("{TEST}-{}", n + 1), "test": TEST,
            "submitted_as": "submit (tx_blob)", "signing_tool": "our SDK", "hash": hash,
            "blob": blob, "tx_type": tx_type, "prelim": text(&["engine_result", "error"]),
            "prelim_detail": text(&["engine_result_message", "error_exception", "error_message"]),
            "unix_time": s.unix_time, "final": "", "validated": Value::Null,
        });
        match &s.note {
            Some(note) => {
                row["step"] = json!(note.step);
                row["intent"] = json!(note.intent);
                row["signed_by"] = json!(note.signed_by);
                row["expected_prelim"] = json!(note.expected_prelim);
                row["expected_final"] = json!(note.expected_final);
            }
            None => {
                row["step"] = json!("resend");
                row["intent"] = json!("submit_and_wait sent the same blob again");
            }
        }
        row
    }

    /// Every submission's record, its outcome read back with `tx`.
    async fn rows(&self, last: u32) -> Vec<Value> {
        let log = self.node.log.lock().unwrap().clone();
        let mut rows = Vec::new();
        let mut seen = std::collections::BTreeMap::new();
        for (n, s) in log.iter().enumerate() {
            let mut row = Self::row_of(n, s);
            let hash = row["hash"].as_str().unwrap_or_default().to_string();
            if let Some(earlier) = seen.get(&hash) {
                row["note"] = json!(format!(
                    "byte-identical to {earlier}: the same transaction ID, whose outcome is that \
                     row's; this submission's answer is its own"
                ));
                row["match"] = json!(false);
                rows.push(row);
                continue;
            }
            seen.insert(hash.clone(), row["id"].as_str().unwrap_or_default().to_string());
            let found = self
                .node
                .raw_request(
                    "tx",
                    json!({"transaction": hash, "min_ledger": self.first_ledger, "max_ledger": last}),
                )
                .await
                .map_err(|e| e.to_string());
            match found {
                Ok(t) if t["validated"] == true => {
                    row["final"] = t["meta"]["TransactionResult"].clone();
                    row["validated"] = json!(true);
                    row["ledger_index"] = t["ledger_index"].clone();
                    row["close_time_iso"] = t["close_time_iso"].clone();
                    row["meta"] = t["meta"].clone();
                }
                // xrpld still knows a refused transaction from its cache, in no
                // ledger: `validated: false` and no ledger index.
                Ok(t) => {
                    row["final"] = json!(NOT_IN_LEDGER);
                    row["validated"] = json!(false);
                    row["tx_status"] = json!(format!(
                        "xrpld's `tx` knows it from its cache only: validated {}, ledger_index {}",
                        t["validated"], t["ledger_index"]
                    ));
                }
                Err(e) => {
                    row["final"] = json!(NOT_IN_LEDGER);
                    row["validated"] = json!(false);
                    row["tx_status"] = json!(e);
                }
            }
            let ep = row["expected_prelim"].as_str().unwrap_or_default().to_string();
            let ef = row["expected_final"].as_str().unwrap_or_default().to_string();
            row["match"] = json!(
                s.note.is_some() && row["prelim"] == ep.as_str() && row["final"] == ef.as_str()
            );
            rows.push(row);
        }
        rows
    }
}

/// The final result expected for a preliminary one.
fn final_of(prelim: &str) -> &str {
    if prelim == "tesSUCCESS" {
        "tesSUCCESS"
    } else {
        NOT_IN_LEDGER
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let url = env("XRPLD_URL");
    // Never a public network: a standalone server on this machine only.
    assert!(
        url.starts_with("http://127.0.0.1:"),
        "XRPLD_URL must be http://127.0.0.1:<port>"
    );
    let record_path = env("RECORD");
    assert!(
        !std::path::Path::new(&record_path).exists(),
        "{record_path} exists: refusing to overwrite it"
    );
    let sdk = env("SDK");
    let seed_byte = u8::from_str_radix(&env("SEED_BYTE"), 16).expect("SEED_BYTE is hex");
    let expect_batch = env("EXPECT_BATCH");
    let expect_weak = env("EXPECT_WEAK");
    assert!(["refused", "signed"].contains(&expect_weak.as_str()));

    let node = Node {
        http: XrplHttpClient::new(&url).unwrap(),
        log: Arc::default(),
        next: Arc::default(),
    };
    let info = node.server_info().await.unwrap().info;
    let network_id = info.network_id.unwrap_or(0);
    let build_version = info.build_version.clone().unwrap_or_default();
    let base_fee = node.fee().await.unwrap().drops.base_fee.parse().unwrap();
    let features = node.raw_request("feature", json!({})).await.unwrap();
    let features = features.get("features").unwrap_or(&features);
    let mut amendments_on: Vec<String> = features
        .as_object()
        .into_iter()
        .flat_map(Map::values)
        .filter(|f| f["enabled"] == true)
        .filter_map(|f| f["name"].as_str().map(str::to_string))
        .collect();
    amendments_on.sort();
    assert!(
        amendments_on.iter().any(|a| a == "BatchV1_1"),
        "BatchV1_1 is not enabled"
    );
    let first_ledger = node.validated_ledger_index().await.unwrap();
    // A standalone server closes a ledger only when told: every 700 ms, as
    // consensus would.
    let pump_client = XrplHttpClient::new(&url).unwrap();
    let pump = tokio::spawn(async move {
        loop {
            let _ = pump_client.raw_request("ledger_accept", json!({})).await;
            tokio::time::sleep(Duration::from_millis(700)).await;
        }
    });
    eprintln!("{sdk}: network {network_id}, {build_version}, base fee {base_fee}");
    let mut run = Run {
        url,
        node,
        sdk,
        network_id,
        base_fee,
        build_version,
        amendments_on,
        first_ledger,
        genesis: Wallet::from_seed(GENESIS_SEED).unwrap(),
        checks: Vec::new(),
    };

    let key = |b: u8| Keypair::from_seed(&Seed::from_bytes([b; 16], KeyType::Secp256k1)).unwrap();
    let (outer, other) = (key(seed_byte), key(seed_byte.wrapping_add(1)));
    run.fund(&outer.classic_address(), "the Batch's outer account (secp256k1)")
        .await;
    run.fund(
        &other.classic_address(),
        "the other account of the Batch, which approves it with a BatchSigner (secp256k1)",
    )
    .await;
    let signed_by = format!(
        "our SDK ({}) autofill, batch::sign_batch (the other account), sign_transaction (the \
         outer account, secp256k1)",
        run.sdk
    );

    // 1. The batch as autofill fills it.
    let filled = run.filled_batch(&outer, &other, 2_000_000).await;
    let (outer_id, inner_ids) = (network_id_of(&filled), inner_network_ids(&filled));
    let (signed, blob) = Run::signed_blob(&filled, &outer, &other);
    run.note(
        "autofill",
        &format!(
            "Batch (all or nothing): the two accounts pay each other, filled by autofill \
             (network {network_id}): NetworkID on the outer transaction {outer_id}, on the inner \
             ones {}",
            Value::from(inner_ids.clone())
        ),
        &signed_by,
        &expect_batch,
        final_of(&expect_batch),
    );
    let answer = run.submit(&blob).await;
    let hash = transaction_id(&hex::decode(&blob).unwrap()).to_string();
    let ledger = if answer["engine_result"] == "tesSUCCESS" {
        run.wait_validated(&hash).await
    } else {
        None
    };
    let mut batches = vec![(
        "autofill",
        signed.clone(),
        json!({"case": "autofill", "outer": outer_id, "inner": inner_ids, "fee": signed["Fee"],
            "sequences": {"outer": signed["Sequence"],
                "inner": signed["RawTransactions"].as_array().unwrap().iter()
                    .map(|w| w["RawTransaction"]["Sequence"].clone()).collect::<Vec<_>>()},
            "hash": hash, "prelim": answer["engine_result"], "ledger": ledger}),
    )];

    // 2. If autofill left an inner transaction without the outer NetworkID:
    //    the same kind of batch, given it by hand (0.9.0's workaround).
    let missing = filled.get("NetworkID").is_some()
        && inner_network_ids(&filled)
            .iter()
            .any(|id| *id == json!("absent"));
    if missing {
        let mut by_hand = run.filled_batch(&outer, &other, 2_000_000).await;
        let id = by_hand["NetworkID"].clone();
        let mut added = 0;
        for w in by_hand["RawTransactions"].as_array_mut().unwrap() {
            let inner = w["RawTransaction"].as_object_mut().unwrap();
            if inner.get("NetworkID").is_none() {
                inner.insert("NetworkID".into(), id.clone());
                added += 1;
            }
        }
        let (signed, blob) = Run::signed_blob(&by_hand, &outer, &other);
        run.note(
            "by-hand",
            &format!(
                "the same kind of Batch, filled by autofill again, with the outer NetworkID {id} \
                 put on its {added} inner transactions by hand before the signatures (what a \
                 0.9.0 user had to do)"
            ),
            &format!("{signed_by}; the inner NetworkID added by hand"),
            "tesSUCCESS",
            "tesSUCCESS",
        );
        let answer = run.submit(&blob).await;
        let hash = transaction_id(&hex::decode(&blob).unwrap()).to_string();
        let ledger = if answer["engine_result"] == "tesSUCCESS" {
            run.wait_validated(&hash).await
        } else {
            None
        };
        batches.push((
            "by-hand",
            signed.clone(),
            json!({"case": "by-hand", "outer": network_id_of(&by_hand),
                "inner": inner_network_ids(&by_hand), "fee": signed["Fee"], "hash": hash,
                "prelim": answer["engine_result"], "ledger": ledger}),
        ));
    }

    // 3. Signing with a weak Ed25519 key (nothing submitted): the identity
    //    point, and the same with a y that is not reduced.
    let mut identity = [0u8; 33];
    identity[0] = 0xED;
    identity[1] = 1;
    let mut unreduced = [0xFFu8; 33];
    unreduced[0] = 0xED;
    unreduced[1] = 0xEE;
    unreduced[32] = 0x7F;
    let mut weak = Vec::new();
    for (name, bytes) in [("identity (ED01 00…00)", identity), ("y = p + 1 (EDEE FF…FF 7F)", unreduced)] {
        let key = WeakEd25519(bytes);
        let account = xrpl_sdk::xrpl_core::address::encode_account_id(
            &xrpl_sdk::xrpl_core::crypto::signing::public_key_to_account_id(&bytes),
        );
        let pay = json!({"TransactionType": "Payment", "Account": account,
            "Destination": other.classic_address(), "Amount": "1000000", "Fee": "12",
            "Sequence": 1});
        let single = match sign_transaction(&pay, &key) {
            Ok(signed) => json!({"signed": true, "hash": transaction_id(
                    &encode_transaction_json(&signed).unwrap()).to_string(),
                "verify_transaction": verify_transaction(&signed).ok()}),
            Err(e) => json!({"signed": false, "error": e.to_string()}),
        };
        let multi_tx = json!({"TransactionType": "Payment", "Account": other.classic_address(),
            "Destination": account, "Amount": "1000000", "Fee": "24", "Sequence": 1,
            "SigningPubKey": ""});
        let multi = match sign_for_multisigning(&multi_tx, &account, &key) {
            Ok(_) => json!({"signed": true}),
            Err(e) => json!({"signed": false, "error": e.to_string()}),
        };
        weak.push(json!({"key": name, "sign_transaction": single, "sign_for_multisigning": multi}));
    }
    let weak_signed = weak
        .iter()
        .any(|w| w["sign_transaction"]["signed"] == true || w["sign_for_multisigning"]["signed"] == true);
    let weak_got = if weak_signed { "signed" } else { "refused" };
    run.check(
        "signing with a weak Ed25519 key (nothing submitted)",
        json!({"expected": expect_weak, "got": weak_got, "match": weak_got == expect_weak,
            "keys": weak}),
    );

    // Let a few more ledgers close, then read everything back.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let last = run.node.validated_ledger_index().await.unwrap();
    let accounts = run
        .accounts(&[
            ("outer", outer.classic_address()),
            ("other", other.classic_address()),
        ])
        .await;
    let mut outcomes = Vec::new();
    for (_, signed, mut outcome) in batches {
        outcome["inner_transactions"] = json!(run.inner_outcomes(&signed, last).await);
        outcomes.push(outcome);
    }
    run.check(
        "Batch inner transactions and NetworkID",
        json!({"network_id": run.network_id, "outcomes": outcomes, "accounts_after": accounts}),
    );
    let rows = run.rows(last).await;
    pump.abort();
    // Every submission the run noted (a resend by submit_and_wait has no note).
    let all_match = rows
        .iter()
        .filter(|r| r["step"] != "resend")
        .all(|r| r["match"] == true);
    let record = json!({
        "label": std::env::var("LABEL").unwrap_or_default(), "sdk": run.sdk, "server": run.url,
        "build_version": run.build_version, "amendments_on": run.amendments_on,
        "numbering": "rippled 3.5.0", "network_id": run.network_id, "base_fee": run.base_fee,
        "started_unix_time": now(), "first_ledger": run.first_ledger, "last_ledger": last,
        "transactions": rows, "ledger_entries": [], "checks": run.checks,
        "tests": {TEST: {"finished": true}},
    });
    std::fs::write(&record_path, serde_json::to_string_pretty(&record).unwrap()).unwrap();
    for r in record["transactions"].as_array().unwrap() {
        eprintln!(
            "{:<28} {:<9} {:<8} prelim {:<24} final {:<26} expected {}/{} match {}",
            r["id"].as_str().unwrap_or_default(),
            r["step"].as_str().unwrap_or_default(),
            r["tx_type"].as_str().unwrap_or_default(),
            r["prelim"].as_str().unwrap_or_default(),
            r["final"].as_str().unwrap_or_default(),
            r["expected_prelim"].as_str().unwrap_or_default(),
            r["expected_final"].as_str().unwrap_or_default(),
            r["match"]
        );
    }
    let weak_match = weak_got == expect_weak;
    println!(
        "done: {} submissions, every one as expected: {all_match}; weak-key signing {weak_got} (expected {expect_weak})",
        record["transactions"].as_array().unwrap().len()
    );
    if !(all_match && weak_match) {
        std::process::exit(1);
    }
}
