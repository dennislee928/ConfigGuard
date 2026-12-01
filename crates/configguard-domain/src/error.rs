use thiserror::Error;

/// Errors raised by pure domain logic.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DomainError {
    #[error("invalid rule id `{0}`: expected format CG-<AREA>-<NNN>")]
    InvalidRuleId(String),
    #[error("invalid severity `{0}`")]
    InvalidSeverity(String),
    #[error("invalid value: {0}")]
    Invalid(String),
}
