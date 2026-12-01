use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ParseError {
    #[error("{file}: file exceeds the {limit} byte limit")]
    TooLarge { file: String, limit: usize },
    #[error("{file}:{line}:{column}: {message}")]
    Syntax {
        file: String,
        line: u32,
        column: u32,
        message: String,
    },
    #[error("{file}: document exceeds structural limits ({what})")]
    LimitExceeded { file: String, what: &'static str },
}
