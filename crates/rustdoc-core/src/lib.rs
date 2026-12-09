//! `rustdoc-core` — Pure, zero-dependency Mongo-like Document DBMS engine
//! designed for multi-process CGI / embedded execution with formal TLA+ conformance.

pub mod auth;
pub mod command;
pub mod crypto;
pub mod index;
pub mod json;
pub mod query;
pub mod storage;

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbError {
    BadRequest(String),
    Unauthorized(String),
    Forbidden(String),
    AlreadyInitialized(String),
    DuplicateKey(String),
    Io(String),
}

impl DbError {
    pub fn http_status(&self) -> u16 {
        match self {
            DbError::BadRequest(_) | DbError::DuplicateKey(_) => 400,
            DbError::Unauthorized(_) => 401,
            DbError::Forbidden(_) | DbError::AlreadyInitialized(_) => 403,
            DbError::Io(_) => 500,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            DbError::BadRequest(_) => "BAD_REQUEST",
            DbError::Unauthorized(_) => "UNAUTHORIZED",
            DbError::Forbidden(_) => "FORBIDDEN",
            DbError::AlreadyInitialized(_) => "ALREADY_INITIALIZED",
            DbError::DuplicateKey(_) => "E11000_DUPLICATE_KEY",
            DbError::Io(_) => "IO_ERROR",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            DbError::BadRequest(s)
            | DbError::Unauthorized(s)
            | DbError::Forbidden(s)
            | DbError::AlreadyInitialized(s)
            | DbError::DuplicateKey(s)
            | DbError::Io(s) => s,
        }
    }
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message())
    }
}
