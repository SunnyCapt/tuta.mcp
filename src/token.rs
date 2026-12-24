//! The token that clients of the HTTP server have to present.

use std::fmt::Write;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{Error, Result};

const BYTES: usize = 32;

/// A random token, wiped from memory when dropped.
#[derive(Clone)]
pub struct Token(Zeroizing<String>);

impl Token {
    /// A new token with 256 bits from the operating system.
    ///
    /// # Errors
    /// When the system has no randomness to give.
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0; BYTES]);
        getrandom::fill(&mut *bytes).map_err(|_| Error::Internal)?;
        let mut text = Zeroizing::new(String::with_capacity(2 * BYTES));
        for byte in bytes.iter() {
            // Writing to a String cannot fail.
            let _ = write!(text, "{byte:02x}");
        }
        Ok(Self(text))
    }

    /// The token in `bytes`, if it looks like one of ours. An empty or
    /// shortened one must never be accepted.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let valid = bytes.len() == 2 * BYTES && bytes.iter().all(u8::is_ascii_hexdigit);
        let text = std::str::from_utf8(bytes).ok().filter(|_| valid)?;
        Some(Self(Zeroizing::new(text.to_owned())))
    }

    /// The text to give to a client.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether `candidate` is this token, in a time that does not tell how much
    /// of it was right.
    #[must_use]
    pub fn matches(&self, candidate: &[u8]) -> bool {
        self.0.as_bytes().ct_eq(candidate).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_long_and_differ() {
        let (one, two) = (
            Token::generate().expect("one"),
            Token::generate().expect("two"),
        );
        assert_eq!(one.expose().len(), 64);
        assert!(one.matches(one.expose().as_bytes()));
        assert!(!one.matches(two.expose().as_bytes()));
        assert!(!one.matches(b""));
        assert!(!one.matches(&one.expose().as_bytes()[..63]));
    }

    #[test]
    fn only_whole_tokens_are_decoded() {
        let token = Token::generate().expect("token");
        let bytes = token.expose().as_bytes();
        assert!(Token::decode(bytes).is_some_and(|t| t.matches(bytes)));
        assert!(Token::decode(b"").is_none());
        assert!(Token::decode(&bytes[1..]).is_none());
        assert!(Token::decode(&[b' '; 64]).is_none());
    }
}
