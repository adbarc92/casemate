use std::{
    collections::BTreeSet,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::Path,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use bulkhead_core::{canonical_sha256_hex, SyncManifest};
use serde_json::{json, Value};
use tempfile::TempDir;

const VALUE: &str = "test-only-private-plaintext-01";
const SCOPE: &[&str] = &["--tenant", "demo", "--vault", "prod"];
const TARGET: &str = "cf-pages:site";

struct Fixture(TempDir);

impl Fixture {
    fn new() -> Self {
        let f = Self(tempfile::tempdir().unwrap());
        let output = f.ok(&["init", "--out-dir", "keys"]);
        for name in [
            "master.key",
            "token_pepper.key",
            "approver.ed25519",
            "killswitch.ed25519",
        ] {
            let path = f.0.path().join("keys").join(name);
            let key = fs::read_to_string(&path).unwrap();
            assert!(!key.trim().is_empty());
            assert!(!output.to_string().contains(key.trim()));
            private(&path);
        }
        for name in ["approver.pub", "killswitch.pub", "killswitch.initial.json"] {
            assert!(f.0.path().join("keys").join(name).is_file());
        }
        f
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bulkhead"));
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("BULKHEAD_") {
                cmd.env_remove(name);
            }
        }
        cmd.current_dir(self.0.path())
            .args(["--keys-dir", "keys", "--db", "vault.db"]);
        cmd
    }

    fn ok(&self, args: &[&str]) -> Value {
        success(self.cmd().args(args).output().unwrap())
    }

    fn fail(&self, args: &[&str]) -> Output {
        let out = self.cmd().args(args).output().unwrap();
        assert!(!out.status.success(), "{args:?}");
        out
    }

    fn set(&self, name: &str, value: &str, extra: &[&str]) -> Value {
        let mut cmd = self.cmd();
        cmd.args(["secret", "set", name, "--targets", TARGET])
            .args(SCOPE)
            .args(extra);
        let out = pipe(cmd, value);
        for buf in [&out.stderr, &out.stdout] {
            assert!(!String::from_utf8_lossy(buf).contains(value.trim_end()));
        }
        success(out)
    }
}

fn private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(path.is_file());
}

fn pipe(mut cmd: Command, value: &str) -> Output {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(value.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn success(out: Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains(VALUE));
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn init_and_signed_switch() {
    let f = Fixture::new();
    let args = ["init", "--out-dir", "keys"];
    let master = f.0.path().join("keys/master.key");
    let first = fs::read(&master).unwrap();
    f.fail(&args);
    assert_eq!(fs::read(&master).unwrap(), first);
    f.ok(&["init", "--out-dir", "keys", "--force"]);
    assert_ne!(fs::read(&master).unwrap(), first);
    assert_eq!(f.ok(&["killswitch", "status"])["effective_level"], 0);
    let mut set = [
        "killswitch",
        "set",
        "--level",
        "0",
        "--seq",
        "1",
        "--reason",
        "ok",
        "--key",
        "keys/killswitch.ed25519",
    ];
    f.ok(&set);
    set[5] = "0";
    f.fail(&set);
    set[5] = "2";
    set[3] = "4";
    f.ok(&set);
    f.fail(&["secret", "list", "--tenant", "demo", "--vault", "prod"]);
    assert_eq!(f.ok(&["killswitch", "status"])["effective_level"], 4);
}

#[test]
fn secret_metadata_and_newline_handling() {
    let f = Fixture::new();
    let a = f.set("TEST_KEY", &format!("{VALUE}\r\n"), &["--stdin"]);
    assert_eq!(a.as_object().unwrap().len(), 4);
    assert_eq!(a["version"], 1);
    assert!(a["fingerprint"].as_str().unwrap().starts_with("fp_v1_"));
    let b = f.set("TEST_KEY", VALUE, &[]);
    assert_eq!(b["version"], 2);
    assert_eq!(a["fingerprint"], b["fingerprint"]);
    let c = f.set("TEST_KEY", &format!("{VALUE}\n"), &["--raw"]);
    assert_ne!(b["fingerprint"], c["fingerprint"]);
    let d = f.set("TEST_KEY", &format!("{VALUE}\n\n"), &["--trim-newline"]);
    assert_eq!(c["fingerprint"], d["fingerprint"]);
    let list = ["secret", "list", "--tenant", "demo", "--vault", "prod"];
    assert_eq!(f.ok(&list), json!([d]));
    let db = fs::read(f.0.path().join("vault.db")).unwrap();
    assert!(!db.windows(VALUE.len()).any(|w| w == VALUE.as_bytes()));
    f.fail(&[
        "secret",
        "set",
        "TEST_KEY",
        "--tenant",
        "demo",
        "--vault",
        "prod",
        "--targets",
        TARGET,
        "--value",
        "forbidden",
    ]);
    f.ok(&[
        "secret", "delete", "TEST_KEY", "--tenant", "demo", "--vault", "prod",
    ]);
    assert_eq!(f.ok(&list), json!([]));
}

#[test]
fn eleuteria_fleet_plan() {
    let f = Fixture::new();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/eleuteria-pages.manifest.toml"
    );
    let manifest: SyncManifest = toml::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let plan = f.ok(&["sync", "--manifest", path, "--dry-run"]);
    assert_eq!(
        plan["payload_sha256"],
        canonical_sha256_hex(&manifest).unwrap()
    );
    let targets = plan["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 9);
    for (t, spec) in targets.iter().zip(&manifest.targets) {
        let names: BTreeSet<_> = spec
            .auth_secrets
            .values()
            .chain(spec.secrets.values())
            .collect();
        assert_eq!(t["target"], spec.target);
        assert_eq!(t["missing_secrets"], json!(names));
        assert_eq!(t["unpinned_secrets"], json!([]));
    }
}

fn pages_mock(listener: TcpListener) {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut stream = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(e) => panic!("mock accept: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new(&stream);
    let mut headers = String::new();
    while !headers.ends_with("\r\n\r\n") {
        assert!(reader.read_line(&mut headers).unwrap() > 0);
    }
    assert!(headers.starts_with("PATCH /client/v4/accounts/account123/pages/projects/site "));
    let headers = headers.to_ascii_lowercase();
    assert!(headers.contains("authorization: bearer sample-api-token"));
    let size: usize = headers
        .lines()
        .find_map(|s| s.strip_prefix("content-length: "))
        .unwrap()
        .parse()
        .unwrap();
    let mut bytes = vec![0; size];
    reader.read_exact(&mut bytes).unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        body["deployment_configs"]["production"]["env_vars"]["APP_KEY"],
        json!({"type":"secret_text","value":VALUE})
    );
    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"success\":true}").unwrap();
}

#[test]
fn approval_live_sync_and_replay() {
    let f = Fixture::new();
    let manifest = json!({"version":1,"tenant":"demo","vault":"prod","targets":[{
        "target":TARGET,"auth_secrets":{"api_token":"CF_TOKEN","account_id":"CF_ACCOUNT"},
        "secrets":{"APP_KEY":"TEST_KEY","ALSO_KEY":"TEST_KEY"}
    }]});
    fs::write(f.0.path().join("m.json"), manifest.to_string()).unwrap();
    for (name, v) in [
        ("CF_TOKEN", "sample-api-token"),
        ("CF_ACCOUNT", "account123"),
        ("TEST_KEY", VALUE),
    ] {
        f.set(name, v, &[]);
    }
    let seal = f.ok(&[
        "approve",
        "--manifest",
        "m.json",
        "--key",
        "keys/approver.ed25519",
        "--out",
        "seal.json",
    ]);
    assert_eq!(
        seal["secret_names"],
        json!(["CF_ACCOUNT", "CF_TOKEN", "TEST_KEY"])
    );
    let plan = f.ok(&["sync", "--manifest", "m.json", "--dry-run"]);
    assert_eq!(plan["payload_sha256"], seal["payload_sha256"]);
    assert_eq!(plan["targets"][0]["missing_secrets"], json!([]));
    assert_eq!(
        plan["targets"][0]["secret_fingerprints"]
            .as_object()
            .unwrap()
            .len(),
        4
    );
    f.fail(&["sync", "--manifest", "m.json"]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || pages_mock(listener));
    let live = [
        "sync",
        "--manifest",
        "m.json",
        "--approval",
        "seal.json",
        "--cf-api-base",
        &base,
    ];
    let res = f.ok(&live);
    server.join().unwrap();
    assert_eq!(res[0]["ok"], true);
    assert!(!res.to_string().contains("sample-api-token"));
    let replay = f.fail(&live);
    assert!(String::from_utf8_lossy(&replay.stderr)
        .to_lowercase()
        .contains("replay"));
    let audit = f.ok(&["audit", "verify"]);
    assert_eq!(audit["valid"], true);
    assert!(audit["entries_checked"].as_u64().unwrap() >= 5);
    f.ok(&["audit", "list"]);
}

struct Server(std::process::Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        self.0.wait().unwrap();
    }
}

fn serve(f: &Fixture, file: &str) -> (Server, String) {
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let url = format!("http://{addr}");
    let mut server = Server(
        f.cmd()
            .args([
                "serve",
                "--bind",
                &addr.to_string(),
                "--bootstrap-admin-token-file",
                file,
            ])
            .args(SCOPE)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "broker exited early"
        );
        if std::net::TcpStream::connect(addr).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "broker startup timed out");
        thread::sleep(Duration::from_millis(25));
    }
    let status = f.ok(&["health", "--url", &url]);
    assert_eq!(status["killswitch_level"], 0);
    assert_eq!(status["audit_valid"], true);
    (server, url)
}

#[test]
fn remote_secret_and_token_lifecycle() {
    let f = Fixture::new();
    let (server, url) = serve(&f, "bootstrap");
    let file = f.0.path().join("bootstrap");
    private(&file);
    let token = fs::read_to_string(&file).unwrap();
    let remote = |args: &[&str]| {
        let mut c = f.cmd();
        c.args(["--url", &url, "--token-env", "TEST_BEARER"])
            .env("TEST_BEARER", &token)
            .args(args);
        c
    };
    let run = |args: &[&str]| {
        let out = remote(args).output().unwrap();
        assert!(!String::from_utf8_lossy(&out.stdout).contains(&token));
        success(out)
    };
    let mut set = remote(&["secret", "set", "APP_KEY", "--targets", TARGET]);
    set.args(SCOPE);
    let meta = success(pipe(set, VALUE));
    let list = ["secret", "list", "--tenant", "demo", "--vault", "prod"];
    assert_eq!(run(&list), json!([meta]));
    let minted = run(&[
        "token",
        "mint",
        "--role",
        "agent",
        "--tenant",
        "demo",
        "--vault",
        "prod",
        "--targets",
        TARGET,
        "--actions",
        "secret_list,sync_plan",
        "--out-file",
        "agent",
    ]);
    let agent = f.0.path().join("agent");
    private(&agent);
    let agent_token = fs::read_to_string(agent).unwrap();
    assert!(!minted.to_string().contains(&agent_token));
    assert_eq!(
        run(&["token", "list", "--tenant", "demo"])
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let agent_list = || {
        remote(&list)
            .env("TEST_BEARER", &agent_token)
            .output()
            .unwrap()
    };
    assert_eq!(success(agent_list()), json!([meta]));
    let id = minted["token_id"].as_str().unwrap();
    assert_eq!(run(&["token", "revoke", id])["revoked"], true);
    assert!(!agent_list().status.success());
    assert_eq!(
        run(&["secret", "delete", "APP_KEY", "--tenant", "demo", "--vault", "prod"])["deleted"],
        true
    );
    assert_eq!(run(&list), json!([]));
    assert_eq!(
        run(&["audit", "list", "--limit", "2"])
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(run(&["audit", "verify"])["valid"], true);
    drop(server);
    let (_restarted, _) = serve(&f, "second");
    assert!(!f.0.path().join("second").exists());
}

#[test]
fn audit_reports_invalid_chain_before_exiting_nonzero() {
    let f = Fixture::new();
    f.set("TEST_KEY", VALUE, &[]);
    let db = f.0.path().join("vault.db");
    let mut bytes = fs::read(&db).unwrap();
    // Change one same-width actor label in the test ledger without breaking SQLite.
    let actor = b"local-admin";
    let i = bytes.windows(actor.len()).position(|w| w == actor).unwrap();
    bytes[i] = b'X';
    fs::write(db, bytes).unwrap();
    let out = f.fail(&["audit", "verify"]);
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["valid"], false);
    assert!(report["first_corrupt_id"].is_number());
}

#[test]
fn invalid_secret_arguments_and_unsigned_writes_are_rejected() {
    let f = Fixture::new();
    let rejected = f.fail(&[
        "secret",
        "set",
        "APP_KEY",
        VALUE,
        "--tenant",
        "demo",
        "--vault",
        "prod",
        "--targets",
        "http:svc",
    ]);
    assert!(!String::from_utf8_lossy(&rejected.stderr).contains(VALUE));
    let mut set = f.cmd();
    set.args(["secret", "set", "APP_KEY", "--targets", "http:svc"])
        .args(SCOPE);
    success(pipe(set, VALUE));
    for auth in ["bearer", "custom:X-Api-Key", "json:token"] {
        let out = f.fail(&[
            "call",
            "--tenant",
            "demo",
            "--vault",
            "prod",
            "--target",
            "http:svc",
            "--method",
            "POST",
            "--host",
            "api.example.com",
            "--path",
            "/write",
            "--auth",
            auth,
            "--secret",
            "APP_KEY",
            "--body",
            "{}",
        ]);
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(error.contains("approval"), "{error}");
        assert!(!error.contains(VALUE));
    }
    let path = f.0.path().join("bad.json");
    for bad in [
        r#"{"version":1,"tenant":"demo","vault":"prod","targets":[{"target":"cf-pages:site","auth_secrets":{"id":"bad"}}]}"#,
        r#"{"version":1,"tenant":"demo","vault":"prod","targets":[{"target":"cf-pages:../site"}]}"#,
        r#"{"version":1,"tenant":"demo","vault":"prod","vault":"other","targets":[{"target":"cf-pages:site"}]}"#,
    ] {
        fs::write(&path, bad).unwrap();
        f.fail(&[
            "approve",
            "--manifest",
            "bad.json",
            "--key",
            "keys/approver.ed25519",
            "--out",
            "bad.seal",
        ]);
        assert!(!f.0.path().join("bad.seal").exists());
    }
}

#[test]
fn existing_database_without_switch_stays_closed() {
    let f = Fixture::new();
    drop(bulkhead_store::SqliteStore::open(&f.0.path().join("vault.db")).unwrap());
    assert_eq!(f.ok(&["killswitch", "status"])["effective_level"], 4);
    f.fail(&["secret", "list", "--tenant", "demo", "--vault", "prod"]);
}

#[test]
fn local_token_management_and_cross_tenant_bootstrap() {
    let f = Fixture::new();
    let meta = f.ok(&[
        "token",
        "mint",
        "--role",
        "admin",
        "--tenant",
        "other",
        "--vault",
        "prod",
        "--out-file",
        "admin",
    ]);
    private(&f.0.path().join("admin"));
    let (_server, _) = serve(&f, "bootstrap");
    assert!(!f.0.path().join("bootstrap").exists());
    assert_eq!(f.ok(&["token", "list", "--tenant", "other"]), json!([meta]));
    assert_eq!(
        f.ok(&["token", "revoke", meta["token_id"].as_str().unwrap()])["revoked"],
        true
    );
}

#[test]
fn local_rotation_and_configuration_precedence() {
    let f = Fixture::new();
    f.set("TEST_KEY", VALUE, &[]);
    let key = |path: &str| fs::read_to_string(f.0.path().join(path)).unwrap();
    f.ok(&["init", "--out-dir", "next"]);
    let mut cmd = f.cmd();
    cmd.env("BULKHEAD_MASTER_KEY_B64", key("next/master.key"))
        .env("BULKHEAD_MASTER_KEY_OLD_B64", key("keys/master.key"))
        .env("BULKHEAD_TOKEN_PEPPER_B64", key("next/token_pepper.key"))
        .env(
            "BULKHEAD_TOKEN_PEPPER_OLD_B64",
            key("keys/token_pepper.key"),
        )
        .args(["secret", "set", "TEST_KEY", "--targets", TARGET])
        .args(SCOPE);
    let saved = success(pipe(cmd, VALUE));
    let db = bulkhead_store::SqliteStore::open(&f.0.path().join("vault.db")).unwrap();
    let record = db.get_secret_record("demo", "prod", "TEST_KEY").unwrap();
    let ring = bulkhead_crypto::VaultKeyring::from_base64(&key("next/master.key"), None).unwrap();
    let owner = bulkhead_crypto::SecretOwner {
        tenant: "demo",
        vault: "prod",
        name: "TEST_KEY",
        version: 2,
    };
    assert_eq!(
        ring.decrypt(&owner, &record.ciphertext)
            .unwrap()
            .expose_bytes(),
        VALUE.as_bytes()
    );
    assert_eq!(saved["version"], 2);
    let mut invalid = f.cmd();
    invalid
        .env("BULKHEAD_MASTER_KEY_B64", "bad-secret-material")
        .args(["audit", "verify"]);
    let failed = invalid.output().unwrap();
    assert!(!failed.status.success());
    assert!(!String::from_utf8_lossy(&failed.stderr).contains("bad-secret-material"));
    success(
        invalid
            .args(["--master-key-b64", &key("next/master.key")])
            .output()
            .unwrap(),
    );
}
