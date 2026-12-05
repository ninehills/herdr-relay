use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, ErrorCode};
use crate::types::{ClientId, HostId, KeyBytes32, SecretString, StreamId};

pub const PATH_HOST_CONTROL: &str = "/v1/host/control";
pub const PATH_PAIR: &str = "/v1/pair";
pub const PATH_CLIENT_STREAM: &str = "/v1/client/stream";
pub const PATH_HOST_STREAM_PREFIX: &str = "/v1/host/stream/";

pub const WS_CLOSE_AUTH_FAILED: u16 = 4001;
pub const WS_CLOSE_CLIENT_REVOKED: u16 = 4003;
pub const WS_CLOSE_SESSION_REPLACED: u16 = 4009;

pub const MAX_SUBFRAME_PLAINTEXT: usize = 32 * 1024;
pub const MAX_WIRE_HOST_NAME_LEN: usize = 128;

pub fn is_valid_wire_host_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_WIRE_HOST_NAME_LEN && !s.chars().any(char::is_control)
}

const SUB_OPEN: u8 = 0x01;
const SUB_STDIN: u8 = 0x02;
const SUB_STDOUT: u8 = 0x03;
const SUB_STDERR: u8 = 0x04;
const SUB_EOF_STDIN: u8 = 0x05;
const SUB_EXIT: u8 = 0x06;
const SUB_ERROR: u8 = 0x07;
const SUB_PAIR_ACK: u8 = 0x08;
const SUB_UNBIND: u8 = 0x09;
const SUB_PAIR_COMMITTED: u8 = 0x0a;
const SUB_HOST_META: u8 = 0x0b;

pub fn host_stream_path(stream_id: &StreamId) -> String {
    format!("{PATH_HOST_STREAM_PREFIX}{stream_id}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    Pair,
    Data,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerControlMsg {
    Challenge {
        nonce: String,
    },
    Registered,
    CodeIssued {
        code: SecretString,
        code_hash: String,
        exp: i64,
    },
    OpenStream {
        stream_id: StreamId,
        host_stream_token: SecretString,
        kind: StreamKind,
        client_id: ClientId,
        #[serde(skip_serializing_if = "Option::is_none")]
        code_hash: Option<String>,
    },
    PairCommitted {
        client_id: ClientId,
    },
    HostRenamed {
        host_name: String,
    },
    Reconciled {
        missing_client_ids: Vec<ClientId>,
    },
    Error {
        code: ErrorCode,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_id: Option<ClientId>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostControlMsg {
    Register {
        access_token: SecretString,
        host_id: HostId,
        host_auth_pk: KeyBytes32,
        sig: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_name: Option<String>,
    },
    RenameHost {
        host_name: String,
    },
    Reconcile {
        active_client_ids: Vec<ClientId>,
    },
    IssueCode,
    PairCommit {
        client_id: ClientId,
    },
    RevokeClient {
        client_id: ClientId,
    },
    RevokeAllCodes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PairClientMsg {
    Pair { code: SecretString },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PairServerMsg {
    PairReady {
        host_id: HostId,
        client_id: ClientId,
        reconnect_token: SecretString,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientStreamMsg {
    Auth {
        host_id: HostId,
        client_id: ClientId,
        reconnect_token: SecretString,
    },
    RevokeSelf {
        host_id: HostId,
        client_id: ClientId,
        reconnect_token: SecretString,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientStreamServerMsg {
    Ready,
    Error { code: ErrorCode, message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostStreamMsg {
    HostStreamAuth { host_stream_token: SecretString },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostStreamServerMsg {
    Ready,
    Error { code: ErrorCode, message: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubFrame {
    Open { cmd: String },
    Stdin(Bytes),
    Stdout(Bytes),
    Stderr(Bytes),
    EofStdin,
    Exit(i32),
    Error { code: String, message: String },
    PairAck,
    Unbind,
    PairCommitted,
    HostMeta { host_name: String },
}

#[derive(Serialize, Deserialize)]
struct OpenPayload {
    cmd: String,
}

#[derive(Serialize, Deserialize)]
struct HostMetaPayload {
    host_name: String,
}

#[derive(Serialize, Deserialize)]
struct SubErrorPayload {
    code: String,
    message: String,
}

fn encode_with_payload(tag: u8, payload: &[u8]) -> Result<Vec<u8>, CoreError> {
    if payload.len() > MAX_SUBFRAME_PLAINTEXT {
        return Err(CoreError::PayloadTooLarge {
            size: payload.len(),
            max: MAX_SUBFRAME_PLAINTEXT,
        });
    }
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(tag);
    out.extend_from_slice(payload);
    Ok(out)
}

fn require_empty(payload: &[u8], name: &str) -> Result<(), CoreError> {
    if !payload.is_empty() {
        return Err(CoreError::InvalidFrame(format!(
            "{name} subframe must have empty payload"
        )));
    }
    Ok(())
}

fn decode_exit(payload: &[u8]) -> Result<SubFrame, CoreError> {
    let bytes: [u8; 4] = payload.try_into().map_err(|_| {
        CoreError::InvalidFrame("EXIT subframe must contain 4-byte i32 LE".to_owned())
    })?;
    Ok(SubFrame::Exit(i32::from_le_bytes(bytes)))
}

impl SubFrame {
    pub fn encode(&self) -> Result<Vec<u8>, CoreError> {
        match self {
            Self::Open { cmd } => {
                let json = serde_json::to_vec(&OpenPayload { cmd: cmd.clone() })?;
                encode_with_payload(SUB_OPEN, &json)
            }
            Self::Stdin(data) => encode_with_payload(SUB_STDIN, data),
            Self::Stdout(data) => encode_with_payload(SUB_STDOUT, data),
            Self::Stderr(data) => encode_with_payload(SUB_STDERR, data),
            Self::EofStdin => Ok(vec![SUB_EOF_STDIN]),
            Self::Exit(code) => encode_with_payload(SUB_EXIT, &code.to_le_bytes()),
            Self::Error { code, message } => {
                let json = serde_json::to_vec(&SubErrorPayload {
                    code: code.clone(),
                    message: message.clone(),
                })?;
                encode_with_payload(SUB_ERROR, &json)
            }
            Self::PairAck => Ok(vec![SUB_PAIR_ACK]),
            Self::Unbind => Ok(vec![SUB_UNBIND]),
            Self::PairCommitted => Ok(vec![SUB_PAIR_COMMITTED]),
            Self::HostMeta { host_name } => {
                let json = serde_json::to_vec(&HostMetaPayload {
                    host_name: host_name.clone(),
                })?;
                encode_with_payload(SUB_HOST_META, &json)
            }
        }
    }

    pub fn decode(raw: &[u8]) -> Result<Self, CoreError> {
        let Some((&tag, payload)) = raw.split_first() else {
            return Err(CoreError::InvalidFrame("empty subframe".to_owned()));
        };
        if payload.len() > MAX_SUBFRAME_PLAINTEXT {
            return Err(CoreError::PayloadTooLarge {
                size: payload.len(),
                max: MAX_SUBFRAME_PLAINTEXT,
            });
        }
        match tag {
            SUB_OPEN => {
                let parsed: OpenPayload = serde_json::from_slice(payload)?;
                Ok(Self::Open { cmd: parsed.cmd })
            }
            SUB_STDIN => Ok(Self::Stdin(Bytes::copy_from_slice(payload))),
            SUB_STDOUT => Ok(Self::Stdout(Bytes::copy_from_slice(payload))),
            SUB_STDERR => Ok(Self::Stderr(Bytes::copy_from_slice(payload))),
            SUB_EOF_STDIN => {
                require_empty(payload, "EOF_STDIN")?;
                Ok(Self::EofStdin)
            }
            SUB_EXIT => decode_exit(payload),
            SUB_ERROR => {
                let parsed: SubErrorPayload = serde_json::from_slice(payload)?;
                Ok(Self::Error {
                    code: parsed.code,
                    message: parsed.message,
                })
            }
            SUB_PAIR_ACK => {
                require_empty(payload, "PAIR_ACK")?;
                Ok(Self::PairAck)
            }
            SUB_UNBIND => {
                require_empty(payload, "UNBIND")?;
                Ok(Self::Unbind)
            }
            SUB_PAIR_COMMITTED => {
                require_empty(payload, "PAIR_COMMITTED")?;
                Ok(Self::PairCommitted)
            }
            SUB_HOST_META => {
                let parsed: HostMetaPayload = serde_json::from_slice(payload)?;
                Ok(Self::HostMeta {
                    host_name: parsed.host_name,
                })
            }
            _ => Err(CoreError::InvalidFrame(format!(
                "unknown subframe type 0x{tag:02x}"
            ))),
        }
    }
}

pub fn chunk_subframes(data: &[u8], build: fn(Bytes) -> SubFrame) -> Vec<SubFrame> {
    data.chunks(MAX_SUBFRAME_PLAINTEXT)
        .map(|chunk| build(Bytes::copy_from_slice(chunk)))
        .collect()
}
