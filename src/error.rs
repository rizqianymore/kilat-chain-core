use thiserror::Error;

pub type ChainResult<T> = Result<T, ChainError>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ChainError {
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid signature scheme: {0}")]
    InvalidSigScheme(String),
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    #[error("invalid transaction hash")]
    InvalidTxHash,
    #[error("wrong chain id: expected {expected}, got {actual}")]
    InvalidChainId { expected: String, actual: String },
    #[error("invalid nonce: expected {expected}, got {actual}")]
    InvalidNonce { expected: u64, actual: u64 },
    #[error("insufficient balance: need {needed}, have {available}")]
    InsufficientBalance { needed: u64, available: u64 },
    #[error("arithmetic overflow")]
    Overflow,
    #[error("transaction amount must be greater than zero")]
    ZeroAmount,
    #[error("transaction timestamp {timestamp} outside accepted window (now {now})")]
    TxTimestampOutOfRange { timestamp: u64, now: u64 },
    #[error("transaction is time-locked until {unlock_time} (block timestamp {current})")]
    TxLocked { unlock_time: u64, current: u64 },
    #[error("invalid multisig policy: {0}")]
    InvalidMultisig(String),
    #[error("mempool is full")]
    MempoolFull,
    #[error("block exceeds maximum transaction count ({max})")]
    BlockTooLarge { max: usize },
    #[error("invalid block height: expected {expected}, got {actual}")]
    InvalidBlockHeight { expected: u64, actual: u64 },
    #[error("block timestamp {actual} is older than previous block timestamp {previous}")]
    InvalidTimestamp { previous: u64, actual: u64 },
    #[error("block produced too soon: previous {previous}, now {now}")]
    BlockTooSoon { previous: u64, now: u64 },
    #[error("invalid previous hash")]
    InvalidPrevHash,
    #[error("invalid block hash")]
    InvalidBlockHash,
    #[error("invalid tx root")]
    InvalidTxRoot,
    #[error("invalid state root: expected {expected}, got {actual}")]
    InvalidStateRoot { expected: String, actual: String },
    #[error("unauthorized proposer {0}")]
    UnauthorizedProposer(String),
    #[error("node has no validator signing key")]
    NoValidatorKey,
    #[error("genesis mismatch: {0}")]
    GenesisMismatch(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("no validators configured")]
    NoValidators,
    #[error("internal storage error: {0}")]
    Storage(String),
}
