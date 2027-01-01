use crate::{audit, McpError};
use casemate_lease::{ActionDecision, AuthDecision, CustodyContract, LeaseEvaluator, ReceiptJournal};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

const ASSUME_ROLE: &str = "aws.sts.assume_role";

/// Only serialize this value to the intended credential_process consumer.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsCredentialProcessOutput {
    pub version: u8,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub expiration: String,
}

impl std::fmt::Debug for AwsCredentialProcessOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsCredentialProcessOutput").finish_non_exhaustive()
    }
}

pub trait StsMinter {
    fn mint(&self, role_arn: &str, session_name: &str, duration_secs: u32)
        -> Result<AwsCredentialProcessOutput, McpError>;
}

pub struct AwsDerivedBroker<M: StsMinter> {
    pub evaluator: LeaseEvaluator,
    pub journal: ReceiptJournal,
    pub minter: M,
    pub kill_switch_active: bool,
}

impl<M: StsMinter> AwsDerivedBroker<M> {
    pub fn credential_process(&mut self, role_arn: &str, session_name: &str, duration_secs: u32,
        now: DateTime<Utc>) -> Result<AwsCredentialProcessOutput, McpError> {
        let request = serde_json::to_vec(&(ASSUME_ROLE,role_arn,session_name,duration_secs))?;
        let mut entry = audit::entry(&self.evaluator,ASSUME_ROLE,role_arn,audit::digest(&request));
        let result = self.issue(role_arn,session_name,duration_secs,now);
        if let Ok(credentials) = &result {
            entry.decision = ActionDecision::Allowed;
            entry.outcome = "issued".into();
            entry.response_digest = audit::digest(&serde_json::to_vec(credentials)?);
        }
        self.journal.append(entry);
        result
    }

    fn issue(&mut self, role_arn: &str, session_name: &str, duration_secs: u32,
        now: DateTime<Utc>) -> Result<AwsCredentialProcessOutput, McpError> {
        if self.kill_switch_active {
            return Err(McpError::KillSwitchActive);
        }
        if self.evaluator.effective().spec().contract != CustodyContract::DerivedDisclosed {
            return Err(McpError::OperationDenied("requires DerivedDisclosed".into()));
        }
        if let AuthDecision::RequireStepUp { digest_sha256 } =
            self.evaluator.check_policy(ASSUME_ROLE, role_arn, now)?
        {
            return Err(McpError::StepUpRequired { digest_sha256 });
        }
        let _ = self.evaluator.authorize(ASSUME_ROLE, role_arn, now)?;
        let mut output = self.minter.mint(role_arn,session_name,duration_secs)?;
        output.version = 1;
        Ok(output)
    }
}
