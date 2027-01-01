//! Offline process races and crash boundaries for the compiled broker.
use base64::{engine::general_purpose::STANDARD, Engine};
use casemate_core::{Action, CasemateError};
use casemate_lease::{
    CallWindowQuota, CustodyContract, LeaseSpec, OperationRule, ReceiptJournal, RiskClass,
    SignedLease,
};
use casemate_mcp::PersistentReceiptStore as Receipts;
use casemate_store::{LeaseQuotaClaim, LeaseQuotaUsage, SqliteStore};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{json, Value};
use std::fs;
use std::future::Future;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStdout, Command};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};

const PACK: &str = r#"
id = "test"
version = "1.0.0"
trust_tier = "AuditedRegistry"
origin = "https://api.example.com"
auth_placement = "BearerHeader"

[[operations]]
id = "test.spend"
method = "POST"
path_template = "/spend"
risk_class = "ExternalVisible"
step_up = false
denied_by_default = false
allowed_params = ["body"]
response_projection = ["ok"]
deny_capability_urls = true
allowed_body_fields = ["cents"]
required_body_fields = ["cents"]
spend_field = "cents"
spend_scale_div = 1
"#;

fn bin(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_casemate"));
    cmd.current_dir(root).env_clear();
    for name in ["PATH", "SystemRoot", "TEMP", "TMP", "TMPDIR"] {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    cmd.args(["--keys-dir", "keys", "--db", "vault.db"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

async fn bounded<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(12), f)
        .await
        .expect("timed out waiting for casemate")
}

fn success(out: &Output) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && !stderr.contains("panicked"),
        "casemate exited with {}: {stderr}",
        out.status
    );
}

async fn cli(root: &Path, args: &[&str], input: &[u8]) -> Value {
    let mut child = bin(root).args(args).stdin(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    bounded(stdin.write_all(input)).await.unwrap();
    drop(stdin);
    let out = bounded(child.wait_with_output()).await.unwrap();
    success(&out);
    serde_json::from_slice(&out.stdout).unwrap()
}

fn key_bytes(path: &Path) -> [u8; 32] {
    let raw = fs::read_to_string(path).unwrap();
    STANDARD
        .decode(raw.trim())
        .unwrap()
        .try_into()
        .unwrap_or_else(|_| panic!("expected a 32-byte Ed25519 key"))
}

struct Vault {
    dir: TempDir,
    url: String,
    hits: Arc<AtomicUsize>,
    stop: oneshot::Sender<()>,
    server: JoinHandle<()>,
}

impl Vault {
    async fn new(step_up: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        cli(root, &["init", "--out-dir", "keys"], b"").await;
        cli(root, &["key", "generate", "--out", "daemon.key"], b"").await;
        cli(
            root,
            &[
                "secret",
                "set",
                "TEST_TOKEN",
                "--tenant",
                "test",
                "--vault",
                "test",
                "--targets",
                "http:api.example.com,http:127.0.0.1",
                "--stdin",
            ],
            b"offline-test-token\n",
        )
        .await;

        let now = Utc::now();
        let spec = LeaseSpec {
            lease_id: "test-lease".into(),
            principal: "test-worker".into(),
            issued_at: now - Duration::minutes(1),
            expires_at: now + Duration::hours(1),
            policy_version: "2.6".into(),
            contract: CustodyContract::Brokered,
            delegable: false,
            max_delegation_depth: 0,
            rules: vec![OperationRule {
                operation: "test.spend".into(),
                resources: vec!["account:test".into()],
                max_calls: 10,
                step_up,
                risk_class: RiskClass::ExternalVisible,
                max_calls_per_window: Some(CallWindowQuota {
                    limit: 6,
                    window_secs: 60,
                }),
                max_spend_cents: Some(500),
            }],
        };
        let owner = SigningKey::from_bytes(&key_bytes(&root.join("keys/approver.ed25519")));
        let holder = SigningKey::from_bytes(&[42; 32]);
        let lease = SignedLease::issue_root(spec, &owner, &holder.verifying_key()).unwrap();
        fs::write(root.join("lease.json"), serde_json::to_vec(&lease).unwrap()).unwrap();
        fs::write(root.join("pack.toml"), PACK).unwrap();

        // Keep accepting even after the expected count so excess executions are observable.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        let (stop, mut shutdown) = oneshot::channel();
        let server = tokio::spawn(async move {
            loop {
                // Drain any already queued requests before reporting the final count.
                let (socket, _) = tokio::select! {
                    biased;
                    accepted = listener.accept() => accepted.unwrap(),
                    _ = &mut shutdown => break,
                };
                count.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(socket);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    assert_ne!(reader.read_line(&mut head).await.unwrap(), 0);
                }
                assert!(head.starts_with("POST /spend "));
                let len: usize = head
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|s| s.strip_prefix("content-length:"))
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                let mut body = vec![0; len];
                reader.read_exact(&mut body).await.unwrap();
                assert_eq!(
                    serde_json::from_slice::<Value>(&body).unwrap(),
                    json!({"cents": 100})
                );
                reader.get_mut().write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                ).await.unwrap();
            }
        });
        Self {
            dir,
            url,
            hits,
            stop,
            server,
        }
    }

    async fn finish(self, expected_hits: usize) {
        let _ = self.stop.send(());
        bounded(self.server).await.unwrap();
        assert_eq!(
            self.hits.load(Ordering::SeqCst),
            expected_hits,
            "unexpected HTTP call count"
        );
    }

    fn store(&self) -> SqliteStore {
        SqliteStore::open(&self.dir.path().join("vault.db")).unwrap()
    }

    fn serve(&self, extra: &[&str]) -> Command {
        let mut cmd = bin(self.dir.path());
        cmd.args([
            "mcp",
            "serve",
            "--pack",
            "pack.toml",
            "--lease",
            "lease.json",
            "--owner-pubkey-file",
            "keys/approver.pub",
            "--daemon-key",
            "daemon.key",
            "--secret",
            "TEST_TOKEN",
            "--tenant",
            "test",
            "--vault",
            "test",
            "--loopback-override",
            &self.url,
        ])
        .args(extra);
        cmd
    }

    fn open(&self, extra: &[&str]) -> Session {
        let mut child = self.serve(extra).stdin(Stdio::piped()).spawn().unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        Session { child, lines }
    }
}

struct Session {
    child: Child,
    lines: Lines<BufReader<ChildStdout>>,
}

impl Session {
    async fn send(&mut self, bytes: &[u8]) {
        let input = self.child.stdin.as_mut().unwrap();
        bounded(input.write_all(bytes)).await.unwrap();
        bounded(input.flush()).await.unwrap();
    }

    async fn reply(&mut self, id: Value) -> Value {
        let Some(line) = bounded(self.lines.next_line()).await.unwrap() else {
            let mut stderr = String::new();
            bounded(
                self.child
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut stderr),
            )
            .await
            .unwrap();
            panic!("unexpected EOF waiting for id {id}: {stderr}");
        };
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["jsonrpc"], "2.0", "{reply}");
        assert_eq!(reply.get("id"), Some(&id), "{reply}");
        assert_ne!(
            reply.get("result").is_some(),
            reply.get("error").is_some(),
            "{reply}"
        );
        reply
    }

    async fn close(mut self) {
        drop(self.child.stdin.take());
        assert_eq!(
            bounded(self.lines.next_line()).await.unwrap(),
            None,
            "extra RPC response"
        );
        success(&bounded(self.child.wait_with_output()).await.unwrap());
    }
}

fn request(method: &str, id: usize) -> String {
    let params = json!({"name": "test.spend", "arguments": {
        "resource": "account:test", "body": {"cents": 100}
    }});
    let rpc = json!({"jsonrpc":"2.0", "id":id, "method":method, "params":params});
    format!("{rpc}\n")
}

// Start every process before waiting for replies. Preflight is a readiness barrier
// that also proves each process sees the same spend and policy before the race.
async fn ready(vault: &Vault, count: usize, args: &[&str], step_up: bool) -> (Vec<Session>, Value) {
    let mut sessions: Vec<_> = (0..count).map(|_| vault.open(args)).collect();
    for session in &mut sessions {
        session.send(request("tools/preflight", 0).as_bytes()).await;
    }
    let mut digest = Value::Null;
    for (i, session) in sessions.iter_mut().enumerate() {
        let reply = session.reply(json!(0)).await;
        let result = &reply["result"];
        assert_eq!(result["allowed"], !step_up, "{reply}");
        assert_eq!(result["step_up_required"], step_up, "{reply}");
        assert_eq!(result["estimated_spend_cents"], 100, "{reply}");
        if i == 0 {
            digest = result["digest_sha256"].clone();
        }
        assert_eq!(result["digest_sha256"], digest);
    }
    assert_eq!(vault.hits.load(Ordering::SeqCst), 0);
    (sessions, digest)
}

#[tokio::test]
async fn multiprocess_16_mcp_quota_and_spend_storm() {
    let vault = Vault::new(false).await;
    let before = vault
        .store()
        .assert_audit_chain_valid()
        .unwrap()
        .entries_checked;
    let (sessions, _) = ready(&vault, 16, &[], false).await;
    let mut workers = JoinSet::new();
    for (i, mut session) in sessions.into_iter().enumerate() {
        workers.spawn(async move {
            let id = 2 * i + 1;
            let batch = request("tools/call", id) + &request("tools/call", id + 1);
            session.send(batch.as_bytes()).await;
            let mut admitted = 0;
            for n in [id, id + 1] {
                let reply = session.reply(json!(n)).await;
                if reply["result"]["isError"] == false {
                    admitted += 1;
                } else {
                    assert_eq!(reply["error"]["code"], -32004, "{reply}");
                }
            }
            session.close().await;
            admitted
        });
    }
    let admitted: usize = workers.join_all().await.into_iter().sum();
    let report = vault.store().assert_audit_chain_valid().unwrap();
    assert!(
        report.entries_checked >= before + 16,
        "missing session audit records"
    );
    assert_eq!(
        admitted, 5,
        "500 cents must admit exactly five 100-cent calls"
    );
    vault.finish(5).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn multiprocess_concurrent_key_generate_lock_safety() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for force in [false, true] {
        let start = Arc::new(tokio::sync::Barrier::new(8));
        let mut workers = JoinSet::new();
        for _ in 0..8 {
            let mut cmd = bin(root);
            cmd.args([
                "key",
                "generate",
                "--out",
                "pair.key",
                "--pub-out",
                "pair.pub",
            ]);
            if force {
                cmd.arg("--force");
            }
            let start = start.clone();
            workers.spawn(async move {
                start.wait().await;
                bounded(cmd.output()).await.unwrap()
            });
        }

        let mut winners = Vec::new();
        for out in workers.join_all().await {
            if out.status.success() {
                success(&out);
                let generated: Value = serde_json::from_slice(&out.stdout).unwrap();
                winners.push(generated["pubkey_b64"].clone());
            } else {
                let err = String::from_utf8_lossy(&out.stderr);
                assert_eq!(out.status.code(), Some(1), "force={force}: {err}");
                assert!(
                    err.contains("another key generate process holds lock")
                        || (!force && err.contains("refusing to overwrite")),
                    "unexpected key generation failure (force={force}): {err}"
                );
            }
        }
        // Forced writers may also complete serially after an earlier writer unlocks.
        assert!(
            !winners.is_empty(),
            "no key writer succeeded (force={force})"
        );
        if !force {
            assert_eq!(winners.len(), 1, "multiple no-clobber writers succeeded");
        }
        let private = SigningKey::from_bytes(&key_bytes(&root.join("pair.key")));
        let public = VerifyingKey::from_bytes(&key_bytes(&root.join("pair.pub"))).unwrap();
        assert_eq!(
            private.verifying_key(),
            public,
            "mismatched pair (force={force})"
        );
        let printed = cli(root, &["key", "pubkey", "--key", "pair.key"], b"").await;
        assert_eq!(printed["pubkey_b64"], STANDARD.encode(public.as_bytes()));
        assert!(
            winners.contains(&printed["pubkey_b64"]),
            "final pair has no matching writer"
        );
    }
}

#[tokio::test]
async fn stdio_framing_and_mid_session_killswitch() {
    let vault = Vault::new(false).await;
    let mut session = vault.open(&[]);
    session
        .send(b"\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\r\n")
        .await;
    let init = session.reply(json!(1)).await;
    assert_eq!(init["result"]["serverInfo"]["name"], "casemate");

    session
        .send(
            b"\xff\xfe\n\
        {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/\0list\"}\n\
        {\"jsonrpc\":\"2.0\",\"id\":3,\"id\":4,\"method\":\"tools/list\"}\n",
        )
        .await;
    for frame in ["invalid UTF-8", "embedded NUL", "duplicate id"] {
        let reply = session.reply(Value::Null).await;
        assert_eq!(reply["error"]["code"], -32700, "{frame}: {reply}");
    }

    let oversized = json!({"jsonrpc":"2.0", "id":5, "method":"tools/list",
        "pad": "x".repeat(6 * 1024 * 1024 / 5)});
    let list = json!({"jsonrpc":"2.0", "id":6, "method":"tools/list"});
    session
        .send(format!("{oversized}\n{list}\n").as_bytes())
        .await;
    let rejected = session.reply(Value::Null).await;
    assert_eq!(rejected["error"]["code"], -32600, "{rejected}");
    let listed = session.reply(json!(6)).await;
    assert_eq!(listed["result"]["tools"][0]["name"], "test.spend");
    session.send(request("tools/preflight", 7).as_bytes()).await;
    assert_eq!(session.reply(json!(7)).await["result"]["allowed"], true);

    let state = cli(
        vault.dir.path(),
        &[
            "killswitch",
            "set",
            "--level",
            "4",
            "--seq",
            "1",
            "--reason",
            "test halt",
            "--key",
            "keys/killswitch.ed25519",
        ],
        b"",
    )
    .await;
    assert_eq!(state["effective_level"], 4);
    session.send(request("tools/call", 8).as_bytes()).await;
    let denied = session.reply(json!(8)).await;
    session.close().await;
    assert_eq!(denied["error"]["code"], -32003, "{denied}");
    vault.finish(0).await;
}

#[tokio::test]
async fn receipt_journal_durability_and_corruption_handling() {
    let vault = Vault::new(false).await;
    let root = vault.dir.path();
    let key = SigningKey::from_bytes(&key_bytes(&root.join("daemon.key")));
    let args = ["--receipts-file", "receipts.jsonl"];
    let path = root.join("receipts.jsonl");
    let mut first = vault.open(&args);
    first.send(request("tools/call", 1).as_bytes()).await;
    let reply = first.reply(json!(1)).await;
    assert_eq!(reply["result"]["isError"], false, "{reply}");
    first.close().await;

    let seed = Receipts::load_from_file(&path).unwrap();
    assert_eq!(seed.len(), 1);
    assert_eq!(seed[0].receipt_id, reply["result"]["receipt_id"]);
    let journal = ReceiptJournal::resume(key.clone(), seed.clone()).unwrap();
    assert!(journal.new_receipts().is_empty());
    let bytes = fs::read(&path).unwrap();
    let line = bytes.strip_suffix(b"\n").expect("missing receipt newline");
    let copy = root.join("copy.jsonl");
    for (case, data) in [
        ("missing final LF", line.to_vec()),
        ("UTF-8 BOM", [b"\xef\xbb\xbf".as_slice(), &bytes].concat()),
        ("torn append", [bytes.as_slice(), b"{\"seq\":2,"].concat()),
        (
            "partial JSON with LF",
            [bytes.as_slice(), b"{\"seq\":2,\n"].concat(),
        ),
    ] {
        fs::write(&copy, data).unwrap();
        assert!(Receipts::load_from_file(&copy).is_err(), "accepted {case}");
    }
    fs::write(&copy, [line, b"\r\n"].concat()).unwrap();
    let crlf =
        ReceiptJournal::resume(key.clone(), Receipts::load_from_file(&copy).unwrap()).unwrap();
    assert_eq!(crlf.receipts(), seed);
    fs::write(&copy, b"").unwrap();
    let empty =
        ReceiptJournal::resume(key.clone(), Receipts::load_from_file(&copy).unwrap()).unwrap();
    assert!(empty.receipts().is_empty());
    // Syntactically complete JSON still needs signature verification on resume.
    let mut altered = seed[0].clone();
    altered.outcome = "changed".into();
    Receipts::append_to_file(&copy, &altered).unwrap();
    assert!(ReceiptJournal::resume(key.clone(), Receipts::load_from_file(&copy).unwrap()).is_err());

    let mut live = vault.open(&args);
    live.send(request("tools/call", 2).as_bytes()).await;
    let ack = live.reply(json!(2)).await;
    assert_eq!(ack["result"]["isError"], false, "{ack}");
    assert_eq!(ack["result"]["receipt"]["seq"], 2);
    // Snapshot immediately after acknowledgement, before touching stdin or waiting for exit.
    let on_ack = Receipts::load_from_file(&path).unwrap();
    assert!(live.child.try_wait().unwrap().is_none());
    let contender = bounded(vault.serve(&args).stdin(Stdio::null()).output())
        .await
        .unwrap();
    let err = String::from_utf8_lossy(&contender.stderr);
    assert_eq!(contender.status.code(), Some(1), "{err}");
    assert!(
        err.contains("receipts journal is locked by another MCP session"),
        "{err}"
    );

    bounded(live.child.kill()).await.unwrap();
    let recovered = Receipts::load_from_file(&path).unwrap();
    let resumed = ReceiptJournal::resume(key, recovered).unwrap();
    let mut restart = vault.open(&args);
    restart.send(request("tools/preflight", 3).as_bytes()).await;
    assert_eq!(restart.reply(json!(3)).await["result"]["allowed"], true);
    restart.close().await;
    vault.finish(2).await;
    assert_eq!(
        (on_ack.len(), resumed.receipts().len()),
        (2, 2),
        "acknowledged receipt missing from disk (before stdin closed, after forced termination)"
    );
    assert_eq!(on_ack[0], seed[0]);
    assert_eq!(on_ack[1].receipt_id, ack["result"]["receipt_id"]);
    assert_eq!(
        serde_json::to_value(&on_ack[1]).unwrap(),
        ack["result"]["receipt"]
    );
    assert_eq!(resumed.receipts(), on_ack);
}

#[tokio::test]
async fn stepup_approval_single_use_multiprocess() {
    let vault = Vault::new(true).await;
    let root = vault.dir.path();
    fs::create_dir(root.join("approvals")).unwrap();
    let args = [
        "--approval-dir",
        "approvals",
        "--approval-timeout-secs",
        "3",
    ];
    let (mut sessions, digest) = ready(&vault, 6, &args, true).await;
    let digest = digest.as_str().unwrap();
    assert_eq!(digest.len(), 64);
    // A marker immediately ahead of the call on each pipe confirms every server
    // has reached the batch before the single approval is published.
    let marker = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    let batch = format!("{marker}\n{}", request("tools/call", 2));
    for session in &mut sessions {
        session.send(batch.as_bytes()).await;
    }
    for session in &mut sessions {
        assert_eq!(
            session.reply(json!(1)).await["result"]["tools"][0]["name"],
            "test.spend"
        );
    }
    assert_eq!(vault.hits.load(Ordering::SeqCst), 0);
    let approval = cli(
        root,
        &[
            "lease",
            "approve-stepup",
            "--digest",
            digest,
            "--owner-key",
            "keys/approver.ed25519",
            "--approval-dir",
            "approvals",
            "--ttl-secs",
            "60",
        ],
        b"",
    )
    .await;
    assert_eq!(approval["approved"], true);
    assert_eq!(approval["digest_sha256"], digest);

    let mut successes = 0;
    for mut session in sessions {
        let reply = session.reply(json!(2)).await;
        session.close().await;
        if reply["result"]["isError"] == false {
            assert_eq!(reply["result"]["receipt"]["decision"], "step_up_approved");
            successes += 1;
        } else {
            assert_eq!(reply["error"]["code"], -32001, "{reply}");
            assert_eq!(reply["error"]["data"]["digest_sha256"], digest);
        }
    }
    assert_eq!(
        successes, 1,
        "one signed approval must authorize exactly one call"
    );
    // Deleting the approval file alone cannot prove durable replay protection.
    let jti = approval["jti"].as_str().unwrap();
    let now = Utc::now();
    let replay = vault.store().consume_jti(
        jti,
        "test",
        Action::CapabilityCallWrite,
        digest,
        now,
        now + Duration::seconds(60),
    );
    assert!(
        matches!(replay, Err(CasemateError::ReplayDetected(ref id)) if id == jti),
        "expected durable JTI rejection: {replay:?}"
    );
    vault.finish(1).await;
}

fn denied(db: &SqliteStore, claim: LeaseQuotaClaim<'_>) {
    let check = db.check_lease_quota(&claim);
    let commit = db.claim_lease_quota(&claim);
    assert!(
        matches!(check, Err(CasemateError::QuotaExceeded(_))),
        "{claim:?}: {check:?}"
    );
    assert!(
        matches!(commit, Err(CasemateError::QuotaExceeded(_))),
        "{claim:?}: {commit:?}"
    );
}

#[test]
fn sqlite_clock_jump_and_window_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("quota.db");
    let db = SqliteStore::open(&path).unwrap();
    let t = DateTime::from_timestamp(1_800_000_000, 987_000_000).unwrap();
    let base = LeaseQuotaClaim {
        lease_id: "clock",
        operation: "test.spend",
        resource: "account:test",
        max_calls: 10,
        window: Some((2, 60)),
        max_spend_cents: Some(500),
        spend_cents: 100,
        now: t,
    };
    // The second call must be stamped at the high-water mark t. Otherwise
    // it would expire early when wall time catches up.
    for (ms, lifetime, window) in [
        (0, 1, 1),
        (-30_000, 2, 2),
        (-120_000, 0, 0),
        (59_999, 0, 0),
        (60_000, 3, 1),
    ] {
        let claim = LeaseQuotaClaim {
            now: t + Duration::milliseconds(ms),
            ..base
        };
        if lifetime == 0 {
            denied(&db, claim);
        } else {
            db.check_lease_quota(&claim).unwrap();
            assert_eq!(
                db.claim_lease_quota(&claim).unwrap(),
                LeaseQuotaUsage {
                    lifetime_calls: lifetime,
                    window_calls: Some(window),
                    lifetime_spend_cents: 100 * lifetime,
                },
                "offset {ms} ms"
            );
        }
    }

    let max = i64::MAX as u64;
    let bound = LeaseQuotaClaim {
        lease_id: "bounds",
        window: None,
        max_spend_cents: Some(max),
        spend_cents: max,
        ..base
    };
    denied(
        &db,
        LeaseQuotaClaim {
            spend_cents: u64::MAX,
            ..bound
        },
    );
    denied(
        &db,
        LeaseQuotaClaim {
            spend_cents: max + 1,
            max_spend_cents: None,
            ..bound
        },
    );
    let invalid = LeaseQuotaClaim {
        max_spend_cents: Some(u64::MAX),
        ..bound
    };
    assert!(matches!(
        db.check_lease_quota(&invalid),
        Err(CasemateError::InvalidInput(_))
    ));
    assert!(matches!(
        db.claim_lease_quota(&invalid),
        Err(CasemateError::InvalidInput(_))
    ));
    db.check_lease_quota(&bound).unwrap();
    let full = db.claim_lease_quota(&bound).unwrap();
    assert_eq!((full.lifetime_calls, full.lifetime_spend_cents), (1, max));
    denied(
        &db,
        LeaseQuotaClaim {
            spend_cents: 1,
            max_spend_cents: None,
            ..bound
        },
    );
    let free = LeaseQuotaClaim {
        spend_cents: 0,
        ..bound
    };
    db.check_lease_quota(&free).unwrap();
    assert_eq!(
        db.claim_lease_quota(&free).unwrap(),
        LeaseQuotaUsage {
            lifetime_calls: 2,
            ..full
        }
    );

    // Independent connections exercise SQLite's transaction boundary. Open
    // before starting the workers so setup errors cannot strand the barrier.
    let race = LeaseQuotaClaim {
        lease_id: "race",
        max_calls: 320,
        window: Some((80, 60)),
        max_spend_cents: Some(6_400),
        ..base
    };
    let stores: Vec<_> = (0..16).map(|_| SqliteStore::open(&path).unwrap()).collect();
    let barrier = Barrier::new(16);
    let mut totals = thread::scope(|scope| {
        let mut workers = Vec::new();
        for store in stores {
            let start = &barrier;
            workers.push(scope.spawn(move || {
                start.wait();
                let mut committed = Vec::new();
                for _ in 0..20 {
                    match store.claim_lease_quota(&race) {
                        Ok(usage) => committed.push(usage.lifetime_calls),
                        Err(CasemateError::QuotaExceeded(_)) => {}
                        Err(e) => panic!("unexpected claim error: {e}"),
                    }
                }
                committed
            }));
        }
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect::<Vec<_>>()
    });
    totals.sort_unstable();
    assert_eq!(totals, (1..=64).collect::<Vec<_>>());
    let reopened = SqliteStore::open(&path).unwrap();
    denied(&reopened, race);
    let probe = LeaseQuotaClaim {
        spend_cents: 0,
        ..race
    };
    reopened.check_lease_quota(&probe).unwrap();
    assert_eq!(
        reopened.claim_lease_quota(&probe).unwrap(),
        LeaseQuotaUsage {
            lifetime_calls: 65,
            window_calls: Some(65),
            lifetime_spend_cents: 6_400,
        }
    );
}

#[tokio::test]
async fn doctor_checks_malformed_env_keys_and_ttl_overflow_returns_error() {
    let vault = Vault::new(false).await;
    let root = vault.dir.path();
    let mut doc = bin(root);
    doc.env("CASEMATE_TOKEN_PEPPER_B64", "not-valid-base64!!!");
    doc.arg("doctor");
    let out = bounded(doc.output()).await.unwrap();
    assert!(
        !out.status.success(),
        "doctor should fail when CASEMATE_TOKEN_PEPPER_B64 is malformed"
    );

    let holder_pub = STANDARD.encode(SigningKey::from_bytes(&[7; 32]).verifying_key().as_bytes());
    let mut att = bin(root);
    att.args([
        "lease",
        "attenuate",
        "--lease",
        "lease.json",
        "--holder-key",
        "daemon.key",
        "--next-holder-pubkey-b64",
        &holder_pub,
        "--actor-id",
        "child",
        "--ttl-secs",
        "9223372036854775807",
        "--out",
        "child.lease.json",
    ]);
    let out = bounded(att.output()).await.unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked"),
        "ttl overflow must return a clean error, not panic: {stderr}"
    );
    assert!(
        stderr.contains("out of range") || stderr.contains("overflow"),
        "unexpected error for ttl overflow: {stderr}"
    );
    vault.finish(0).await;
}
