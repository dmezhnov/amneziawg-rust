//! Messages for the operator, on stderr.

use std::fmt::Display;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Silent,
    Error,
    Verbose,
}

pub struct Log {
    level: Level,
    prefix: String,
}

impl Log {
    pub fn new(level: Level, prefix: impl Into<String>) -> Self {
        Self { level, prefix: prefix.into() }
    }

    pub fn error(&self, message: impl Display) {
        if self.level >= Level::Error {
            eprintln!("ERROR: {}{message}", self.prefix);
        }
    }

    /// Pass `format_args!`: the text is only made when it is shown.
    pub fn verbose(&self, message: impl Display) {
        if self.level >= Level::Verbose {
            eprintln!("DEBUG: {}{message}", self.prefix);
        }
    }
}
