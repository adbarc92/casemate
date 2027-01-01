//! Frozen 10x-100x scale performance & correctness oracle for casemate-guard + casemate-packs.
//! Run with: `cargo test --release -p casemate-packs --test perf_oracle -- --nocapture`

use casemate_core::SecretString;
use casemate_guard::Redactor;
use casemate_packs::{compile_openapi_json, project_response_json};
use serde_json::{json, Value};
use std::time::Instant;

fn build_large_openapi(endpoint_count: usize) -> String {
    let mut paths = serde_json::Map::new();
    for i in 0..endpoint_count {
        let path_key = format!("/v1/resources/{i}/items/{{item_id}}");
        let is_mint = i % 25 == 0;
        let op_path = if is_mint {
            format!("/v1/auth/token/{i}/{{item_id}}")
        } else {
            path_key
        };
        paths.insert(
            op_path,
            json!({
                "parameters": [
                    { "name": "item_id", "in": "path" },
                    { "name": "tenant", "in": "query" }
                ],
                "get": {
                    "operationId": format!("svc.item.get_{i}"),
                    "parameters": [
                        { "name": "item_id", "in": "path" },
                        { "name": "expand", "in": "query" }
                    ],
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/ItemEnvelope" }
                                }
                            }
                        }
                    }
                },
                "post": {
                    "operationId": format!("svc.item.comment_{i}"),
                    "responses": {
                        "201": {
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/ItemEnvelope" }
                                }
                            }
                        }
                    }
                }
            }),
        );
    }
    let doc = json!({
        "openapi": "3.0.3",
        "info": { "title": "ScaleBench", "version": "2.1.0" },
        "servers": [{ "url": "https://api.scalebench.example/api" }],
        "components": {
            "schemas": {
                "ItemEnvelope": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "title": { "type": "string" },
                        "status": { "type": "string" },
                        "owner": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string" },
                                "handle": { "type": "string" },
                                "api_key": { "type": "string" },
                                "access_token": { "type": "string" }
                            }
                        },
                        "tags": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "name": { "type": "string" },
                                    "secret_note": { "type": "string" }
                                }
                            }
                        },
                        "download_url": { "type": "string" },
                        "signed_url": { "type": "string" }
                    }
                }
            }
        },
        "paths": paths
    });
    serde_json::to_string(&doc).expect("valid openapi json")
}

fn build_large_response(rows: usize, secret: &str) -> Value {
    let mut items = Vec::with_capacity(rows);
    for i in 0..rows {
        let title = if i % 200 == 0 {
            format!("Release {i} leaked={secret} end")
        } else {
            format!("Normal release item number {i} with clean metadata payload")
        };
        items.push(json!({
            "id": format!("item-{i}"),
            "title": title,
            "status": "open",
            "owner": {
                "id": format!("usr-{i}"),
                "handle": format!("dev-{i}"),
                "email": format!("dev-{i}@example.com"),
                "internal_hash": "deadbeef"
            },
            "unused_blob": "x".repeat(128),
            "extra_1": 1,
            "extra_2": 2,
            "extra_3": true
        }));
    }
    Value::Array(items)
}

#[test]
fn perf_oracle_redactor_compiler_projector_10x_scale() {
    let secret = SecretString::new("bk_live_SuperSecretTokenValue9876543210".to_owned());
    let redactor = Redactor::from_secrets(&[&secret]);

    // 1. OpenAPI compiler @ 400 paths (800 ops) x 10 iterations
    let spec = build_large_openapi(400);
    assert!(spec.len() < casemate_packs::compiler::MAX_OPENAPI_BYTES);
    let t0 = Instant::now();
    for _ in 0..10 {
        let pack = compile_openapi_json("scale", &spec).expect("openapi compile succeeds");
        assert_eq!(pack.operations.len(), 800);
        // Correctness: sensitive fields must never appear in projections
        assert!(pack.operations.iter().all(|op| {
            !op.response_projection
                .iter()
                .any(|p| p.contains("api_key") || p.contains("download_url") || p.contains("secret"))
        }));
    }
    let compile_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // 2. Positive JSON projector + redactor @ 2,000 rows x 10 iterations (100,000 strings projected)
    let raw_resp = build_large_response(2_000, secret.expose());
    let allowed = vec![
        "id".to_owned(),
        "title".to_owned(),
        "status".to_owned(),
        "owner.id".to_owned(),
        "owner.handle".to_owned(),
    ];
    let t1 = Instant::now();
    let mut total_redacted = 0usize;
    let mut total_stripped = 0usize;
    for _ in 0..10 {
        let proj = project_response_json(&raw_resp, &allowed, true, Some(&redactor))
            .expect("projection succeeds");
        total_redacted += proj.redacted_count;
        total_stripped += proj.stripped_fields_count;
        let arr = proj.value.as_array().expect("array");
        assert_eq!(arr.len(), 2_000);
        let first_title = arr[0]["title"].as_str().expect("title");
        assert!(!first_title.contains("SuperSecretTokenValue"));
        assert!(first_title.contains("[REDACTED]"));
    }
    let project_ms = t1.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(total_redacted, 100);
    assert!(total_stripped > 0);

    // 3. Redactor clean-string fast path (50,000 clean strings) + 16 MiB streaming throughput
    let clean_inputs: Vec<String> = (0..5_000)
        .map(|i| format!("https://api.github.com/repos/org/repo/issues/{i}?state=open&page=1"))
        .collect();
    let t2 = Instant::now();
    let mut clean_hits = 0usize;
    for _ in 0..10 {
        for s in &clean_inputs {
            let (out, n) = redactor.redact_str(s);
            clean_hits += n;
            assert_eq!(out.len(), s.len());
        }
    }
    let clean_str_ms = t2.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(clean_hits, 0);

    let mut payload = vec![b'a'; 16 * 1024 * 1024];
    let marker = secret.expose().as_bytes();
    for pos in (1024..payload.len() - marker.len()).step_by(2 * 1024 * 1024) {
        payload[pos..pos + marker.len()].copy_from_slice(marker);
    }
    let t3 = Instant::now();
    let mut stream = redactor.stream();
    let mut out_bytes = 0usize;
    let mut stream_hits = 0usize;
    for chunk in payload.chunks(64 * 1024) {
        let (out, n) = stream.push(chunk);
        out_bytes += out.len();
        stream_hits += n;
    }
    let (tail, n) = stream.finish();
    out_bytes += tail.len();
    stream_hits += n;
    let stream_ms = t3.elapsed().as_secs_f64() * 1000.0;
    let stream_mb_s = (payload.len() as f64 / (1024.0 * 1024.0)) / (stream_ms / 1000.0);
    assert_eq!(stream_hits, 8);
    assert!(out_bytes > 15 * 1024 * 1024);

    eprintln!(
        "PERF_ORACLE compile_10x800ops={compile_ms:.2}ms project_10x2000rows={project_ms:.2}ms clean_50k_strs={clean_str_ms:.2}ms stream_16MiB={stream_ms:.2}ms ({stream_mb_s:.1} MB/s)"
    );

    // Enforce release-mode regression ceilings (with headroom for noisy CI/laptop contention)
    // so catastrophic slowdowns fail the frozen oracle automatically.
    #[cfg(not(debug_assertions))]
    {
        assert!(
            compile_ms < 500.0,
            "OpenAPI compile_10x800ops regressed above 500ms ceiling: {compile_ms:.2}ms"
        );
        assert!(
            project_ms < 500.0,
            "projector project_10x2000rows regressed above 500ms ceiling: {project_ms:.2}ms"
        );
        assert!(
            clean_str_ms < 50.0,
            "redactor clean_50k_strs regressed above 50ms ceiling: {clean_str_ms:.2}ms"
        );
        assert!(
            stream_mb_s > 1_500.0,
            "redactor stream_16MiB regressed below 1500 MB/s floor: {stream_mb_s:.1} MB/s"
        );
    }
}
