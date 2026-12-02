//! Markers for values RailMon takes out before they leave the host.
//!
//! A removed value becomes `[redacted:<class>]`: it is gone and cannot be
//! compared. A replaced value becomes `[pseudonym:<class>:<tag>]`: the same
//! value gives the same tag under the same key, so two records can still be
//! compared for change, and without the key the tag says nothing about the
//! value. The class says what kind of value stood there, so a reader can tell
//! a credential from a query string without seeing either.
//!
//! The scanner writes the same markers from `tools/scan/sanitize.py`. One key
//! and one value give one tag on both sides, so a login in a bundle and the
//! same login in a record are one pseudonym:
//! `tests/fixtures/sanitize-vectors-v1.json` holds both to that.

use anyhow::{bail, Result};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// The kinds of value a marker can name, the scanner's `CLASSES`. A type and
/// not a string, because whatever stands in the class position is written to
/// the output: a real value passed where its class belongs does not compile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Credential,
    Person,
    Query,
    Account,
    PathUser,
}

impl Class {
    pub const ALL: [Class; 5] = [
        Class::Credential,
        Class::Person,
        Class::Query,
        Class::Account,
        Class::PathUser,
    ];

    /// The class as a marker spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Credential => "credential",
            Class::Person => "person",
            Class::Query => "query",
            Class::Account => "account",
            Class::PathUser => "path-user",
        }
    }

    /// The class a word names, or `None` for a word that names none.
    // Only the vector test reads a class from text so far; the capture names
    // its one class in code.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn parse(word: &str) -> Option<Class> {
        Class::ALL.into_iter().find(|class| class.as_str() == word)
    }
}

/// A tag keeps the first 8 bytes of the HMAC, 16 hexadecimal characters: two
/// values of one class share a tag only by chance, among billions of values.
const TAG_BYTES: usize = 8;

/// What `key_id` hashes in place of a value. It holds no zero byte and every
/// message `pseudonym` hashes holds one, so the two never hash the same thing.
const KEY_ID_CONTEXT: &[u8] = b"rail-sanitize-key-id-v1";
const KEY_ID_BYTES: usize = 4;

/// The marker for a value that was removed and cannot be compared.
pub fn removed(class: Class) -> String {
    format!("[redacted:{}]", class.as_str())
}

/// The marker for a value that was replaced. The same value gives the same
/// marker under the same key; another key, or another class, gives another.
/// The value is hashed exactly as read: a login in another case is another
/// login.
// No record carries a pseudonym yet, so only the vector test calls this and
// `key_id`: it holds the tag equal to the scanner's before one does.
#[cfg_attr(not(test), allow(dead_code))]
pub fn pseudonym(key: &[u8], class: Class, value: &str) -> Result<String> {
    if key.is_empty() {
        // An HMAC with no key is a plain hash, and a plain hash of a login
        // name is undone by hashing guesses.
        bail!("a pseudonym needs a key");
    }
    // The class is hashed in front of the value and ended by a zero byte, so
    // one string in two classes gives two tags.
    let digest = mac(key, &[class.as_str().as_bytes(), &[0], value.as_bytes()])?;
    Ok(format!(
        "[pseudonym:{}:{}]",
        class.as_str(),
        hex(&digest[..TAG_BYTES])
    ))
}

/// A short name for `key`. Two hosts that hold the same key get the same id,
/// so comparing ids tells them so without either showing its key.
#[cfg_attr(not(test), allow(dead_code))]
pub fn key_id(key: &[u8]) -> Result<String> {
    if key.is_empty() {
        bail!("a key id needs a key");
    }
    Ok(hex(&mac(key, &[KEY_ID_CONTEXT])?[..KEY_ID_BYTES]))
}

/// HMAC-SHA-256 under `key` of the parts, one after another.
fn mac(key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>> {
    // HMAC takes a key of any length, so this fails for no key a caller can
    // pass; the error is returned all the same, not unwrapped.
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("the sanitization key cannot key an HMAC"))?;
    for part in parts {
        mac.update(part);
    }
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/sanitize-vectors-v1.json")).unwrap()
    }

    fn unhex(text: &str) -> Vec<u8> {
        assert_eq!(text.len() % 2, 0, "{text}");
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn tags_and_key_ids_are_the_shared_vectors() {
        let file = vectors();
        let cases = file["vectors"].as_array().unwrap();
        assert!(!cases.is_empty());
        for case in cases {
            let name = &case["name"];
            let key = unhex(case["key_hex"].as_str().unwrap());
            let class = Class::parse(case["class"].as_str().unwrap()).unwrap();
            let value = case["value"].as_str().unwrap();
            assert_eq!(
                pseudonym(&key, class, value).unwrap(),
                case["marker"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(
                key_id(&key).unwrap(),
                case["key_id"].as_str().unwrap(),
                "{name}"
            );
        }
    }

    #[test]
    fn every_class_has_its_removed_marker_in_the_shared_list() {
        let file = vectors();
        let markers: Vec<&str> = file["markers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|marker| marker.as_str().unwrap())
            .collect();
        for class in Class::ALL {
            assert!(markers.contains(&removed(class).as_str()), "{class:?}");
        }
        assert_eq!(removed(Class::Credential), "[redacted:credential]");
        assert_eq!(removed(Class::PathUser), "[redacted:path-user]");
    }

    #[test]
    fn a_word_that_names_no_class_is_none() {
        for class in Class::ALL {
            assert_eq!(Class::parse(class.as_str()), Some(class));
        }
        // `detected` is a reason a value went, not a class of value; a host
        // is not a class at all.
        for word in ["", "detected", "host", "Credential", "path_user", "alice"] {
            assert_eq!(Class::parse(word), None, "{word}");
        }
    }

    #[test]
    fn nothing_is_hashed_without_a_key() {
        assert!(pseudonym(b"", Class::Account, "alice").is_err());
        assert!(key_id(b"").is_err());
    }

    #[test]
    fn the_same_value_and_key_give_the_same_marker_and_another_gives_another() {
        let key = b"rail-sanitize-test-key";
        let alice = pseudonym(key, Class::Account, "alice").unwrap();
        assert_eq!(alice, pseudonym(key, Class::Account, "alice").unwrap());
        assert_ne!(alice, pseudonym(key, Class::Account, "bob").unwrap());
        assert_ne!(alice, pseudonym(key, Class::PathUser, "alice").unwrap());
        assert_ne!(
            alice,
            pseudonym(b"another-key", Class::Account, "alice").unwrap()
        );
        // The value never appears in what replaces it.
        assert!(!alice.contains("alice"), "{alice}");
        assert_eq!(alice.len(), "[pseudonym:account:]".len() + 16);
    }
}
