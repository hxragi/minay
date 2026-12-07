use core::fmt;
use std::io;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Dns(&'static str),
    Tls(String),
    Http(String),
    Config(String),
    NoWorkingIp(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "i/o error: {err}"),
            Self::Dns(msg) => write!(f, "dns error: {msg}"),
            Self::Tls(msg) => write!(f, "tls error: {msg}"),
            Self::Http(msg) => write!(f, "http error: {msg}"),
            Self::Config(msg) => write!(f, "config error: {msg}"),
            Self::NoWorkingIp(domain) => write!(f, "no reachable frontend ip for {domain}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
