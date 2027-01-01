use super::*;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::SigningKey;

fn key(n: u8) -> SigningKey { SigningKey::from_bytes(&[n;32]) }

fn now() -> DateTime<Utc> { DateTime::from_timestamp(1_800_000_000,0).unwrap() }

fn spec() -> LeaseSpec {
    LeaseSpec {
        lease_id: "lease-1".into(), principal: "alice".into(), issued_at: now(),
        expires_at: now()+Duration::hours(1), policy_version: "v2".into(),
        contract: CustodyContract::Brokered, delegable: true, max_delegation_depth: 2,
        rules: vec![
            OperationRule { operation:"get".into(), resources:vec!["A".into(),"B".into()], max_calls:4, step_up:false, risk_class:RiskClass::ReadOnly, max_calls_per_window: None, max_spend_cents: None },
            OperationRule { operation:"put".into(), resources:vec!["B".into()], max_calls:2, step_up:true, risk_class:RiskClass::Mutating, max_calls_per_window: None, max_spend_cents: None },
        ]
    }
}

fn issue(spec: LeaseSpec) -> SignedLease {
    SignedLease::issue_root(spec, &key(1), &key(2).verifying_key()).unwrap()
}

fn verify(lease: &SignedLease) -> Result<EffectiveLease,LeaseError> {
    lease.verify(&key(1).verifying_key(), now())
}

fn params() -> AttenuationParams {
    AttenuationParams {
        actor_id: "worker".into(), allowed_operations: Some(vec!["get".into()]),
        allowed_resources: Some(vec!["A".into()]), max_calls_cap:Some(2),
        expires_at_cap:Some(now()+Duration::minutes(10)), delegable:true,
        max_calls_per_window_cap: None, max_spend_cents_cap: None,
    }
}

fn child() -> SignedLease {
    issue(spec()).attenuate(&key(2),&key(3).verifying_key(),params()).unwrap()
}

#[test]
fn root_binds_owner_spec_and_initial_holder() {
    let root = issue(spec());
    let grant = verify(&root).unwrap();
    assert_eq!(grant.spec(), &spec());
    assert_eq!(grant.holder(), &key(2).verifying_key());
    assert_eq!(grant.delegation_depth(),0);
    assert!(root.verify(&key(9).verifying_key(),now()).is_err());
    let mut forged = root.clone();
    forged.issuer_pubkey_b64 = encoding::public_key(&key(9).verifying_key());
    assert!(verify(&forged).is_err());
    forged = root.clone();
    forged.spec.rules[0].step_up = true;
    assert!(verify(&forged).is_err());
    forged = root.clone();
    forged.root_holder_pubkey_b64 = encoding::public_key(&key(9).verifying_key());
    assert!(verify(&forged).is_err());
    assert!(root.attenuate(&key(9), &key(3).verifying_key(),params()).is_err());
}

#[test]
fn offline_delegation_survives_wire_roundtrip() {
    let first = child();
    let leaf = first.attenuate(&key(3), &key(4).verifying_key(), AttenuationParams {
        max_calls_cap:Some(1), actor_id:"leaf".into(), ..Default::default()
    }).unwrap();
    let decoded = serde_json::from_slice(&serde_json::to_vec(&leaf).unwrap()).unwrap();
    let grant = verify(&decoded).unwrap();
    assert_eq!(grant.delegation_depth(),2);
    assert_eq!(grant.holder(),&key(4).verifying_key());
    let effective = grant.spec();
    assert!(!effective.delegable);
    assert_eq!(effective.expires_at, params().expires_at_cap.unwrap());
    assert_eq!(effective.rules.len(),1);
    assert_eq!(effective.rules[0].resources,["A"]);
    assert_eq!(effective.rules[0].max_calls,1);
    assert_eq!(verify(&first).unwrap().spec().rules[0].max_calls,2);
    let mut tampered = leaf;
    tampered.attenuations[1].actor_id.push('!');
    assert!(verify(&tampered).is_err());
}

#[test]
fn blocks_cannot_be_spliced_across_roots_or_siblings() {
    let mut alternative = spec();
    alternative.lease_id.push('2');
    let mut other = issue(alternative);
    other.attenuations = child().attenuations;
    assert!(verify(&other).is_err());
    let mut leaf = child().attenuate(&key(3), &key(4).verifying_key(), params()).unwrap();
    let mut sibling = params();
    sibling.actor_id.push('2');
    leaf.attenuations[0] = issue(spec()).attenuate(&key(2), &key(3).verifying_key(), sibling).unwrap().attenuations.remove(0);
    assert!(verify(&leaf).is_err());
}

#[test]
fn time_bounds_checked_at_verification_and_on_every_use() {
    let root = issue(spec());
    let owner = key(1).verifying_key();
    assert!(root.verify(&owner, now()-Duration::seconds(1)).is_err());
    assert!(root.verify(&owner, spec().expires_at).is_err());
    let expired = params().expires_at_cap.unwrap();
    assert!(child().verify(&owner,expired).is_err());
    let mut session = LeaseEvaluator::new(verify(&child()).unwrap());
    assert!(session.authorize("get","A",expired).is_err());
}

#[test]
fn only_exact_matches_spend_per_operation_budgets() {
    let mut session = LeaseEvaluator::new(verify(&child()).unwrap());
    for (op,res) in [("Get","A"),("get","A/child"),("get","B"),("put","A")] {
        assert!(session.authorize(op,res,now()).is_err());
    }
    for _ in 0..2 {
        assert_eq!(session.authorize("get","A",now()).unwrap(),AuthDecision::Allow);
    }
    assert!(matches!(session.authorize("get","A",now()), Err(LeaseError::BudgetExhausted)));
    let mut session = LeaseEvaluator::new(verify(&issue(spec())).unwrap());
    assert!(session.authorize("put","A",now()).is_err());
    for _ in 0..2 {
        let AuthDecision::RequireStepUp {digest_sha256} = session.authorize("put","B",now()).unwrap() else {panic!("missing step-up")};
        assert_eq!(digest_sha256.len(),64);
    }
    assert!(session.authorize("put","B",now()).is_err());
    assert_eq!(session.authorize("get","B",now()).unwrap(),AuthDecision::Allow);
}

#[test]
fn canonical_digest_covers_the_structured_grant() {
    let mut spec = spec();
    spec.principal.push_str("\n\"rules\":[]");
    let digest = render_approval_digest(&spec);
    assert_eq!(digest,render_approval_digest(&spec));
    assert_eq!(digest.sha256_hex,casemate_core::canonical_sha256_hex(&spec).unwrap());
    assert!(!digest.canonical_text.contains('\n'));
    assert_eq!(serde_json::from_str::<LeaseSpec>(&digest.canonical_text).unwrap(),spec);
    spec.rules[0].max_calls += 1;
    assert_ne!(digest,render_approval_digest(&spec));
}

fn entry() -> ReceiptEntry {
    ReceiptEntry { lease_id:"lease-1".into(),delegation_depth:1,operation:"get".into(),resource:"A".into(),
        contract:CustodyContract::Brokered,decision:ActionDecision::Allowed,outcome:"ok".into(),
        policy_version:"v2".into(),request_digest:"a".repeat(64),response_digest:"b".repeat(64),
        flow_labels:vec![FlowLabel::Private("A".into()),FlowLabel::Pii] }
}

#[test]
fn signed_checkpoints_pin_prefix_even_after_more_appends() {
    let daemon = key(5).verifying_key();
    let mut journal = ReceiptJournal::new(key(5));
    verify_receipt_chain(&[], &daemon, Some(&journal.checkpoint())).unwrap();
    let first = journal.append(entry());
    let checkpoint = journal.checkpoint();
    let second = journal.append(entry());
    assert_ne!(first.receipt_id, second.receipt_id);
    assert_eq!(second.prev_hash,casemate_core::canonical_sha256_hex(&first).unwrap());
    let receipts = journal.receipts();
    verify_receipt_chain(receipts,&daemon,Some(&checkpoint)).unwrap();
    verify_receipt_chain(receipts,&daemon,None).unwrap();
    let head = journal.checkpoint();
    for len in 0..2 {
        assert!(verify_receipt_chain(&receipts[..len],&daemon,Some(&head)).is_err());
    }
    let mut fork = ReceiptJournal::new(key(5));
    fork.append(entry());
    assert!(verify_receipt_chain(receipts,&daemon,Some(&fork.checkpoint())).is_err());
    let mut forged = head;
    forged.timestamp += Duration::seconds(1);
    assert!(verify_receipt_chain(receipts,&daemon,Some(&forged)).is_err());
}

#[test]
fn receipts_reject_tampering_wrong_daemon_gaps_and_signed_forks() {
    let mut journal = ReceiptJournal::new(key(5));
    let a = journal.append(entry());
    let b = journal.append(entry());
    let c = journal.append(entry());
    let daemon = key(5).verifying_key();
    assert!(verify_receipt_chain(journal.receipts(), &key(6).verifying_key(),None).is_err());
    let mut fork = ReceiptJournal::new(key(5));
    let other = fork.append(entry());
    for chain in [vec![a.clone(),c], vec![b.clone(),a.clone()], vec![other,b.clone()]] {
        assert!(verify_receipt_chain(&chain,&daemon,None).is_err());
    }
    let mut changed = b.clone();
    changed.flow_labels.clear();
    assert!(verify_receipt_chain(&[a.clone(),changed],&daemon,None).is_err());
    let mut unsigned = b;
    unsigned.signature_b64.clear();
    assert!(verify_receipt_chain(&[a,unsigned],&daemon,None).is_err());
}

#[test]
fn fallback_seals_with_integrity_and_reports_its_real_assurance() {
    let backend = SameUidCustody::new([1;32]);
    assert_eq!(backend.assurance_level(),AssuranceLevel::SameUidFallback);
    let mut sealed = backend.seal(b"secret").unwrap();
    assert_ne!(sealed,backend.seal(b"secret").unwrap());
    assert_eq!(backend.unseal(&sealed).unwrap(),b"secret");
    assert!(SameUidCustody::new([2;32]).unseal(&sealed).is_err());
    sealed[0] ^= 1;
    assert!(backend.unseal(&sealed).is_err());
    assert!(backend.unseal(&[]).is_err());
    assert_eq!(WindowsServiceDescriptor::default().principal,r"NT SERVICE\casemate");
    let mut digest = render_approval_digest(&spec());
    let approver = DeterministicTestApprover::new(true);
    assert!(approver.verify_approval(&digest).unwrap());
    assert!(!DeterministicTestApprover::new(false).verify_approval(&digest).unwrap());
    digest.canonical_text.push('!');
    assert!(!approver.verify_approval(&digest).unwrap());
}

#[test]
fn window_quota_and_spend_cap_attenuate_monotonically_and_reject_widening() {
    let mut s = spec();
    s.rules[0].max_calls_per_window = Some(CallWindowQuota {
        limit: 15,
        window_secs: 86_400,
    });
    s.rules[0].max_spend_cents = Some(5_000);
    let root = issue(s);

    let narrowed = root
        .attenuate(
            &key(2),
            &key(3).verifying_key(),
            AttenuationParams {
                actor_id: "subagent".into(),
                allowed_operations: Some(vec!["get".into()]),
                allowed_resources: Some(vec!["A".into()]),
                max_calls_cap: Some(3),
                expires_at_cap: None,
                delegable: true,
                max_calls_per_window_cap: Some(CallWindowQuota {
                    limit: 10,
                    window_secs: 86_400,
                }),
                max_spend_cents_cap: Some(2_500),
            },
        )
        .unwrap();
    let eff = verify(&narrowed).unwrap();
    assert_eq!(
        eff.spec().rule("get").unwrap().max_calls_per_window,
        Some(CallWindowQuota {
            limit: 10,
            window_secs: 86_400,
        })
    );
    assert_eq!(eff.spec().rule("get").unwrap().max_spend_cents, Some(2_500));

    // Widening window limit (11 > 10) must fail.
    assert!(matches!(
        narrowed.attenuate(
            &key(3),
            &key(4).verifying_key(),
            AttenuationParams {
                actor_id: "widener".into(),
                max_calls_per_window_cap: Some(CallWindowQuota {
                    limit: 11,
                    window_secs: 86_400,
                }),
                ..Default::default()
            }
        ),
        Err(LeaseError::Widening("max_calls_per_window"))
    ));

    // Shortening window duration (3600 < 86400) increases allowed rate -> must fail.
    assert!(matches!(
        narrowed.attenuate(
            &key(3),
            &key(4).verifying_key(),
            AttenuationParams {
                actor_id: "widener".into(),
                max_calls_per_window_cap: Some(CallWindowQuota {
                    limit: 5,
                    window_secs: 3_600,
                }),
                ..Default::default()
            }
        ),
        Err(LeaseError::Widening("max_calls_per_window"))
    ));

    // Widening spend cap (2501 > 2500) must fail.
    assert!(matches!(
        narrowed.attenuate(
            &key(3),
            &key(4).verifying_key(),
            AttenuationParams {
                actor_id: "widener".into(),
                max_spend_cents_cap: Some(2_501),
                ..Default::default()
            }
        ),
        Err(LeaseError::Widening("max_spend_cents"))
    ));

    let mut bad = spec();
    bad.rules[0].max_spend_cents = Some(0);
    assert!(SignedLease::issue_root(bad, &key(1), &key(2).verifying_key()).is_err());
    let mut bad_w = spec();
    bad_w.rules[0].max_calls_per_window = Some(CallWindowQuota {
        limit: 0,
        window_secs: 60,
    });
    assert!(SignedLease::issue_root(bad_w, &key(1), &key(2).verifying_key()).is_err());
}

#[test]
fn rejects_weak_keys_blank_resources_and_exact_expiry_stepup() {
    let mut blank = spec();
    blank.rules[0].resources = vec!["   ".into()];
    assert!(SignedLease::issue_root(blank, &key(1), &key(2).verifying_key()).is_err());

    let mut dup = spec();
    dup.rules[0].resources = vec!["A".into(), "A".into()];
    assert!(SignedLease::issue_root(dup, &key(1), &key(2).verifying_key()).is_err());

    // Weak (identity) Ed25519 verifying key must be rejected in issue_root and verify.
    let mut id_bytes = [0u8; 32];
    id_bytes[0] = 1;
    let weak = ed25519_dalek::VerifyingKey::from_bytes(&id_bytes).unwrap();
    assert!(SignedLease::issue_root(spec(), &key(1), &weak).is_err());
    let valid = issue(spec());
    assert!(valid.verify(&weak, now()).is_err());

    // Step-up exact expiry boundary (`now == expires_at`) must be Expired, and near-MAX_UTC must not panic.
    let digest = render_approval_digest(&spec());
    let approval = SignedStepUpApproval::sign(&digest.sha256_hex, &key(1), 60, now()).unwrap();
    assert!(matches!(
        approval.verify(&key(1).verifying_key(), &digest, now() + Duration::seconds(60)),
        Err(LeaseError::Expired)
    ));
    let near_max = DateTime::<Utc>::MAX_UTC - Duration::seconds(10);
    let max_app = SignedStepUpApproval::sign(&digest.sha256_hex, &key(1), 5, near_max).unwrap();
    max_app
        .verify(&key(1).verifying_key(), &digest, near_max)
        .expect("verification near MAX_UTC must not panic on skew addition");
}
