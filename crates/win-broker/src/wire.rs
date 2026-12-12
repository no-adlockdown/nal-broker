use crate::{Action, Operation, Request, Response};
use anyhow::{Context, Result};
use prost::Message;
use uuid::Uuid;

#[derive(Clone, PartialEq, Message)]
pub struct BrokerRequest {
    #[prost(uint32, tag = "1")]
    pub version: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub request_id: Vec<u8>,
    #[prost(enumeration = "RequestOperation", tag = "3")]
    pub operation: i32,
    #[prost(string, tag = "4")]
    pub path: String,
    #[prost(string, repeated, tag = "5")]
    pub args: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum RequestOperation {
    Unknown = 0,
    Check = 1,
    Elevate = 2,
    Drop = 3,
}

impl From<Request> for BrokerRequest {
    fn from(request: Request) -> Self {
        Self {
            version: request.version,
            request_id: request.request_id.as_bytes().to_vec(),
            operation: match request.operation {
                Operation::Check => RequestOperation::Check,
                Operation::Elevate => RequestOperation::Elevate,
                Operation::Drop => RequestOperation::Drop,
            } as i32,
            path: request.path,
            args: request.args,
        }
    }
}

impl TryFrom<BrokerRequest> for Request {
    type Error = anyhow::Error;
    fn try_from(value: BrokerRequest) -> Result<Self> {
        let operation = match RequestOperation::try_from(value.operation)? {
            RequestOperation::Check => Operation::Check,
            RequestOperation::Elevate => Operation::Elevate,
            RequestOperation::Drop => Operation::Drop,
            RequestOperation::Unknown => anyhow::bail!("unknown operation"),
        };
        Ok(Self {
            version: value.version,
            request_id: Uuid::from_slice(&value.request_id).context("invalid request ID")?,
            operation,
            path: value.path,
            args: value.args,
        })
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct BrokerResponse {
    #[prost(uint32, tag = "1")]
    pub version: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub request_id: Vec<u8>,
    #[prost(enumeration = "ResponseAction", tag = "3")]
    pub action: i32,
    #[prost(string, optional, tag = "4")]
    pub rule_id: Option<String>,
    #[prost(uint32, optional, tag = "5")]
    pub pid: Option<u32>,
    #[prost(string, tag = "6")]
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum ResponseAction {
    Unknown = 0,
    Deny = 1,
    Allow = 2,
    Elevate = 3,
    DropRights = 4,
}

impl From<Response> for BrokerResponse {
    fn from(response: Response) -> Self {
        Self {
            version: response.version,
            request_id: response
                .request_id
                .map_or_else(Vec::new, |id| id.as_bytes().to_vec()),
            action: match response.action {
                Action::Deny => ResponseAction::Deny,
                Action::Allow => ResponseAction::Allow,
                Action::Elevate => ResponseAction::Elevate,
                Action::DropRights => ResponseAction::DropRights,
            } as i32,
            rule_id: response.rule_id,
            pid: response.pid,
            reason: response.reason,
        }
    }
}

impl TryFrom<BrokerResponse> for Response {
    type Error = anyhow::Error;
    fn try_from(value: BrokerResponse) -> Result<Self> {
        let action = match ResponseAction::try_from(value.action)? {
            ResponseAction::Deny => Action::Deny,
            ResponseAction::Allow => Action::Allow,
            ResponseAction::Elevate => Action::Elevate,
            ResponseAction::DropRights => Action::DropRights,
            ResponseAction::Unknown => anyhow::bail!("unknown response action"),
        };
        Ok(Self {
            version: value.version,
            request_id: if value.request_id.is_empty() {
                None
            } else {
                Some(Uuid::from_slice(&value.request_id)?)
            },
            action,
            rule_id: value.rule_id,
            pid: value.pid,
            reason: value.reason,
        })
    }
}

pub use common_proto::ipc::v1 as v2;

pub fn identity_digest(evidence: &v2::FileEvidence) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(evidence.encode_to_vec()).into()
}

pub fn folder_argument(path: &str) -> Result<&str> {
    path.strip_suffix('.')
        .filter(|path| !path.is_empty())
        .context("missing Explorer folder sentinel")
}

#[cfg(windows)]
#[derive(serde::Serialize, serde::Deserialize)]
pub struct ConsentPrompt {
    pub path: String,
    pub sha256: String,
    pub signer: String,
    pub args: Vec<String>,
    pub justification: bool,
}
