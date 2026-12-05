//! Markers for values RailMon takes out before they leave the host.
//!
//! A removed value becomes `[redacted:<class>]`: it is gone and cannot be
//! compared. A replaced value becomes `[pseudonym:<class>:<tag>]`: the same
//! value gives the same tag, on this host and on every other, so two records
//! can still be compared for change. The tag is a hash with no key. It keeps
//! a value out of plain sight, and whoever hashes guesses at a login name
//! finds it. The class says what kind of value stood there, so a reader can
//! tell a credential from a query string without seeing either.
//!
//! The scanner writes the same markers from `tools/scan/sanitize.py`. One
//! value gives one tag on both sides, so a login in a bundle and the same
//! login in a record are one pseudonym:
//! `tests/fixtures/sanitize-vectors-v2.json` holds both to that.

use sha2::{Digest, Sha256};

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

/// A tag keeps the first 8 bytes of the SHA-256, 16 hexadecimal characters:
/// two values of one class share a tag only by chance, among billions of
/// values.
const TAG_BYTES: usize = 8;

/// The marker for a value that was removed and cannot be compared.
pub fn removed(class: Class) -> String {
    format!("[redacted:{}]", class.as_str())
}

/// The marker for a value that was replaced. The same value gives the same
/// marker on every host, and another class gives another. The value is
/// hashed exactly as read: a login in another case is another login.
///
/// The tag is a SHA-256 with no key. Two records compare by it, and it keeps
/// a value out of plain sight; it does not keep a login name from whoever
/// hashes a list of likely ones.
// No record carries a pseudonym yet, so only the vector test calls this: it
// holds the tag equal to the scanner's before one does.
#[cfg_attr(not(test), allow(dead_code))]
pub fn pseudonym(class: Class, value: &str) -> String {
    // The class is hashed in front of the value and ended by a zero byte, so
    // one string in two classes gives two tags.
    let mut hash = Sha256::new();
    hash.update(class.as_str().as_bytes());
    hash.update([0u8]);
    hash.update(value.as_bytes());
    let digest = hash.finalize();
    format!(
        "[pseudonym:{}:{}]",
        class.as_str(),
        hex(&digest[..TAG_BYTES])
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/sanitize-vectors-v2.json")).unwrap()
    }

    #[test]
    fn tags_are_the_shared_vectors() {
        let file = vectors();
        let cases = file["vectors"].as_array().unwrap();
        assert!(!cases.is_empty());
        for case in cases {
            let name = &case["name"];
            let class = Class::parse(case["class"].as_str().unwrap()).unwrap();
            let value = case["value"].as_str().unwrap();
            assert_eq!(
                pseudonym(class, value),
                case["marker"].as_str().unwrap(),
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
    fn the_same_value_gives_the_same_marker_and_another_gives_another() {
        let alice = pseudonym(Class::Account, "alice");
        assert_eq!(alice, pseudonym(Class::Account, "alice"));
        assert_ne!(alice, pseudonym(Class::Account, "bob"));
        assert_ne!(alice, pseudonym(Class::PathUser, "alice"));
        // The value never appears in what replaces it.
        assert!(!alice.contains("alice"), "{alice}");
        assert_eq!(alice.len(), "[pseudonym:account:]".len() + 16);
    }
}
