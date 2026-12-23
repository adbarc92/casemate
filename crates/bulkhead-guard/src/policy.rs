//! Fail-closed policy engine. Every check must pass; the first failure is returned as an
//! error. A successful decision still reports whether owner approval is required.

use bulkhead_core::{
    Action, BulkheadError, Result, Role, SecretMeta, TargetRef, TokenMeta,
    MAX_CLOCK_FUTURE_SKEW_SECS,
};
use chrono::{DateTime, Utc};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub requires_approval: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Copy)]
pub struct PolicyContext<'a> {
    pub token: &'a TokenMeta,
    pub action: Action,
    pub target: &'a TargetRef,
    pub secret_metas: &'a [SecretMeta],
    pub killswitch_level: u8,
    pub now: DateTime<Utc>,
}

pub fn evaluate_policy(ctx: &PolicyContext<'_>) -> Result<PolicyDecision> {
    let token = ctx.token;

    if token.revoked_at.is_some() {
        return Err(BulkheadError::Unauthorized(format!(
            "token '{}' is revoked",
            token.token_id
        )));
    }
    if ctx.now >= token.expires_at {
        return Err(BulkheadError::Unauthorized(format!(
            "token '{}' is expired",
            token.token_id
        )));
    }
    if (token.created_at - ctx.now).num_seconds() > MAX_CLOCK_FUTURE_SKEW_SECS {
        return Err(BulkheadError::Unauthorized(format!(
            "token '{}' has a creation time in the future",
            token.token_id
        )));
    }

    if ctx.killswitch_level >= ctx.action.block_level() {
        return Err(BulkheadError::KillSwitchActive(format!(
            "kill switch level {} blocks '{}'",
            ctx.killswitch_level,
            ctx.action.as_str()
        )));
    }

    let is_admin = token.role == Role::Admin;

    if !is_admin && !token.allowed_actions.contains(&ctx.action) {
        return Err(BulkheadError::Forbidden(format!(
            "token '{}' may not perform '{}'",
            token.token_id,
            ctx.action.as_str()
        )));
    }
    if !is_admin && !token.allowed_targets.iter().any(|t| t == ctx.target.as_str()) {
        return Err(BulkheadError::Forbidden(format!(
            "token '{}' may not access target '{}'",
            token.token_id, ctx.target
        )));
    }

    for meta in ctx.secret_metas {
        if meta.tenant != token.tenant || meta.vault != token.vault {
            return Err(BulkheadError::Forbidden(format!(
                "secret '{}' is outside the token's tenant/vault",
                meta.name
            )));
        }
        if !meta.allowed_targets.iter().any(|t| t == ctx.target.as_str()) {
            return Err(BulkheadError::Forbidden(format!(
                "secret '{}' is not pinned to target '{}'",
                meta.name, ctx.target
            )));
        }
    }

    let requires_approval = ctx.action.requires_owner_approval();
    let reason = if requires_approval {
        format!("'{}' allowed pending owner approval", ctx.action.as_str())
    } else {
        format!("'{}' allowed", ctx.action.as_str())
    };
    Ok(PolicyDecision {
        allowed: true,
        requires_approval,
        reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    const NOW: i64 = 1_800_000_000;
    const TARGET: &str = "http:api.example";

    fn at(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(secs, 0).single().expect("valid timestamp")
    }

    fn token(role: Role) -> TokenMeta {
        TokenMeta {
            token_id: "tok-1".into(),
            role,
            tenant: "acme".into(),
            vault: "prod".into(),
            allowed_actions: vec![Action::CapabilityCallRead, Action::CapabilityCallWrite],
            allowed_targets: vec![TARGET.into()],
            created_at: at(NOW - 3600),
            expires_at: at(NOW + 3600),
            revoked_at: None,
        }
    }

    fn secret(tenant: &str, vault: &str, targets: &[&str]) -> SecretMeta {
        SecretMeta {
            tenant: tenant.into(),
            vault: vault.into(),
            name: "API_KEY".into(),
            version: 1,
            fingerprint: "fp".into(),
            allowed_targets: targets.iter().map(|t| (*t).to_string()).collect(),
            created_at: at(NOW - 7200),
            rotated_at: at(NOW - 7200),
        }
    }

    fn eval(
        token: &TokenMeta,
        action: Action,
        target: &str,
        secrets: &[SecretMeta],
        level: u8,
    ) -> Result<PolicyDecision> {
        let target = TargetRef::parse(target).unwrap();
        evaluate_policy(&PolicyContext {
            token,
            action,
            target: &target,
            secret_metas: secrets,
            killswitch_level: level,
            now: at(NOW),
        })
    }

    fn pinned() -> Vec<SecretMeta> {
        vec![secret("acme", "prod", &[TARGET])]
    }

    #[test]
    fn allows_read_without_approval() {
        let d = eval(&token(Role::Agent), Action::CapabilityCallRead, TARGET, &pinned(), 0).unwrap();
        assert!(d.allowed);
        assert!(!d.requires_approval);
    }

    #[test]
    fn allows_write_with_approval_required() {
        let d = eval(&token(Role::Agent), Action::CapabilityCallWrite, TARGET, &pinned(), 0).unwrap();
        assert!(d.allowed);
        assert!(d.requires_approval);
    }

    #[test]
    fn revoked_token_unauthorized() {
        let mut t = token(Role::Admin);
        t.revoked_at = Some(at(NOW - 10));
        let err = eval(&t, Action::CapabilityCallRead, TARGET, &pinned(), 0).unwrap_err();
        assert!(matches!(err, BulkheadError::Unauthorized(_)), "{err}");
    }

    #[test]
    fn expired_token_unauthorized_at_exact_expiry() {
        let mut t = token(Role::Admin);
        t.expires_at = at(NOW);
        let err = eval(&t, Action::CapabilityCallRead, TARGET, &pinned(), 0).unwrap_err();
        assert!(matches!(err, BulkheadError::Unauthorized(_)), "{err}");
    }

    #[test]
    fn future_created_token_unauthorized() {
        let mut t = token(Role::Agent);
        t.created_at = at(NOW + MAX_CLOCK_FUTURE_SKEW_SECS + 1);
        let err = eval(&t, Action::CapabilityCallRead, TARGET, &pinned(), 0).unwrap_err();
        assert!(matches!(err, BulkheadError::Unauthorized(_)), "{err}");

        t.created_at = at(NOW + MAX_CLOCK_FUTURE_SKEW_SECS);
        assert!(eval(&t, Action::CapabilityCallRead, TARGET, &pinned(), 0).is_ok());
    }

    #[test]
    fn killswitch_blocks_at_and_above_block_level_even_for_admin() {
        let admin = token(Role::Admin);
        for (action, level) in [
            (Action::CapabilityCallWrite, 1),
            (Action::CapabilityCallRead, 2),
            (Action::SecretWrite, 3),
            (Action::SecretList, 4),
            (Action::AuditRead, 5),
        ] {
            assert_eq!(action.block_level(), level);
            let err = eval(&admin, action, TARGET, &pinned(), level).unwrap_err();
            assert!(matches!(err, BulkheadError::KillSwitchActive(_)), "{err}");
            let err = eval(&admin, action, TARGET, &pinned(), u8::MAX).unwrap_err();
            assert!(matches!(err, BulkheadError::KillSwitchActive(_)), "{err}");
            assert!(eval(&admin, action, TARGET, &pinned(), level - 1).is_ok());
        }
    }

    #[test]
    fn action_not_granted_forbidden() {
        let err = eval(&token(Role::Agent), Action::SecretWrite, TARGET, &pinned(), 0).unwrap_err();
        assert!(matches!(err, BulkheadError::Forbidden(_)), "{err}");
    }

    #[test]
    fn target_not_granted_forbidden() {
        let other = "http:other.example";
        let secrets = vec![secret("acme", "prod", &[other])];
        let err = eval(&token(Role::Agent), Action::CapabilityCallRead, other, &secrets, 0)
            .unwrap_err();
        assert!(matches!(err, BulkheadError::Forbidden(_)), "{err}");
    }

    #[test]
    fn target_match_is_exact() {
        let near = "http:api.example2";
        let secrets = vec![secret("acme", "prod", &[near])];
        let err = eval(&token(Role::Agent), Action::CapabilityCallRead, near, &secrets, 0)
            .unwrap_err();
        assert!(matches!(err, BulkheadError::Forbidden(_)), "{err}");
    }

    #[test]
    fn admin_bypasses_action_and_target_grants() {
        let mut admin = token(Role::Admin);
        admin.allowed_actions.clear();
        admin.allowed_targets.clear();
        let other = "cf-pages:site";
        let secrets = vec![secret("acme", "prod", &[other])];
        assert!(eval(&admin, Action::SyncPlan, other, &secrets, 0).is_ok());
    }

    #[test]
    fn secret_tenant_mismatch_forbidden_even_for_admin() {
        let secrets = vec![secret("other", "prod", &[TARGET])];
        let err = eval(&token(Role::Admin), Action::CapabilityCallRead, TARGET, &secrets, 0)
            .unwrap_err();
        assert!(matches!(err, BulkheadError::Forbidden(_)), "{err}");
    }

    #[test]
    fn secret_vault_mismatch_forbidden_even_for_admin() {
        let secrets = vec![secret("acme", "staging", &[TARGET])];
        let err = eval(&token(Role::Admin), Action::CapabilityCallRead, TARGET, &secrets, 0)
            .unwrap_err();
        assert!(matches!(err, BulkheadError::Forbidden(_)), "{err}");
    }

    #[test]
    fn unpinned_secret_forbidden_even_for_admin() {
        for targets in [&[][..], &["http:other.example"][..]] {
            let secrets = vec![secret("acme", "prod", targets)];
            let err = eval(&token(Role::Admin), Action::CapabilityCallRead, TARGET, &secrets, 0)
                .unwrap_err();
            assert!(matches!(err, BulkheadError::Forbidden(_)), "{err}");
        }
    }

    #[test]
    fn one_bad_secret_among_good_ones_forbidden() {
        let secrets = vec![
            secret("acme", "prod", &[TARGET]),
            secret("acme", "prod", &["http:other.example"]),
        ];
        let err = eval(&token(Role::Agent), Action::CapabilityCallRead, TARGET, &secrets, 0)
            .unwrap_err();
        assert!(matches!(err, BulkheadError::Forbidden(_)), "{err}");
    }

    #[test]
    fn no_secrets_is_allowed() {
        assert!(eval(&token(Role::Agent), Action::CapabilityCallRead, TARGET, &[], 0).is_ok());
    }
}
