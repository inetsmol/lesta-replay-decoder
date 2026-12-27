use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::{DECODER_PROTOCOL_VERSION, DECODER_VERSION};

pub const DECODER_SCHEMA_VERSION: u32 = 1;
pub const DECODER_NAME: &str = "lesta-replay-decoder";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecoderProfile {
    Events,
    Summary,
    Analysis,
    Audit,
    Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecoderStatus {
    Ok,
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecoderIssue {
    pub code: String,
    pub message: String,
    pub details: BTreeMap<String, Value>,
}

impl DecoderIssue {
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        details: BTreeMap<String, Value>,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecoderProvenance {
    pub decoder: String,
    pub implementation: String,
    pub protocol_version: u32,
    pub binary_sha256: Option<String>,
}

impl DecoderProvenance {
    pub fn rust(binary_sha256: Option<String>) -> Self {
        Self {
            decoder: DECODER_NAME.to_string(),
            implementation: "rust".to_string(),
            protocol_version: DECODER_PROTOCOL_VERSION,
            binary_sha256,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecoderEnvelope<T> {
    pub schema_version: u32,
    pub decoder_version: String,
    pub profile: DecoderProfile,
    pub status: DecoderStatus,
    pub data: Option<T>,
    pub warnings: Vec<DecoderIssue>,
    pub errors: Vec<DecoderIssue>,
    pub provenance: DecoderProvenance,
}

impl<T> DecoderEnvelope<T> {
    pub fn success(
        profile: DecoderProfile,
        data: T,
        warnings: Vec<DecoderIssue>,
        binary_sha256: Option<String>,
    ) -> Self {
        Self {
            schema_version: DECODER_SCHEMA_VERSION,
            decoder_version: DECODER_VERSION.to_string(),
            profile,
            status: DecoderStatus::Ok,
            data: Some(data),
            warnings,
            errors: Vec::new(),
            provenance: DecoderProvenance::rust(binary_sha256),
        }
    }

    pub fn validate(&self) -> Result<(), DecoderContractError> {
        if self.schema_version != DECODER_SCHEMA_VERSION {
            return Err(DecoderContractError::UnsupportedSchema {
                expected: DECODER_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.decoder_version != DECODER_VERSION {
            return Err(DecoderContractError::DecoderVersionMismatch);
        }
        if self.provenance.decoder != DECODER_NAME
            || self.provenance.implementation != "rust"
            || self.provenance.protocol_version != DECODER_PROTOCOL_VERSION
        {
            return Err(DecoderContractError::InvalidProvenance);
        }
        for issue in self.warnings.iter().chain(&self.errors) {
            if issue.code.trim().is_empty()
                || issue.message.trim().is_empty()
                || issue.code.contains('\0')
                || issue.message.contains('\0')
            {
                return Err(DecoderContractError::InvalidIssue);
            }
        }
        if let Some(binary_sha256) = &self.provenance.binary_sha256 {
            if binary_sha256.len() != 64
                || !binary_sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(DecoderContractError::InvalidBinarySha256);
            }
        }
        match self.status {
            DecoderStatus::Ok
                if self.data.is_none()
                    || !self.errors.is_empty()
                    || (matches!(
                        self.profile,
                        DecoderProfile::Events | DecoderProfile::Summary | DecoderProfile::Analysis
                    ) && self.provenance.binary_sha256.is_none()) =>
            {
                Err(DecoderContractError::InvalidStatusPayload)
            }
            DecoderStatus::Error if self.data.is_some() || self.errors.is_empty() => {
                Err(DecoderContractError::InvalidStatusPayload)
            }
            _ => Ok(()),
        }
    }
}

impl DecoderEnvelope<Value> {
    pub fn failure(profile: DecoderProfile, error: DecoderIssue) -> Self {
        Self {
            schema_version: DECODER_SCHEMA_VERSION,
            decoder_version: DECODER_VERSION.to_string(),
            profile,
            status: DecoderStatus::Error,
            data: None,
            warnings: Vec::new(),
            errors: vec![error],
            provenance: DecoderProvenance::rust(None),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DecoderContractError {
    #[error("unsupported decoder schema: expected {expected}, got {actual}")]
    UnsupportedSchema { expected: u32, actual: u32 },
    #[error("decoder_version does not match the compiled decoder version")]
    DecoderVersionMismatch,
    #[error("decoder provenance does not match the binary handshake")]
    InvalidProvenance,
    #[error("warning/error entries require non-empty code and message")]
    InvalidIssue,
    #[error("provenance.binary_sha256 must be a lowercase hexadecimal SHA-256")]
    InvalidBinarySha256,
    #[error("decoder status, data and errors are inconsistent")]
    InvalidStatusPayload,
}
