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
//! The scanner writes the same markers, from `python/rail_sanitize`. One
//! value gives one tag on both sides, so a login in a bundle and the same
//! login in a record are one pseudonym: that package's `vectors.json`
//! holds both to that.
//!
//! `TextRules::sanitize_text` writes a marker over each value its rules find
//! in a string: a vendor's key, an email address, a phone number, a US social
//! security number, a card number. A rule reads how a value is written and
//! nothing else. They are that package's rules, and `vectors.json` lists what
//! each must make of which string, for both sides.
//!
//! A policy says which classes of value are removed, replaced or kept, and
//! whether the capture changes a record at all. `Policy::load` reads it as
//! the scanner does (`tools/scan/sanitize.py`): the default policy the
//! scanner ships, built in here, with an operator's own file laid over it,
//! unless `RAIL_SANITIZE=off`. `tests/fixtures/sanitize-policy-v1.json`
//! lists settings and files with what each loader must make of them.
//!
//! `TextSanitizer` is the record step: of a record that is a conversation
//! with a model it changes the text people and the model wrote, and a
//! vendor's key anywhere in it, and it changes no other record. `Sink::emit`
//! runs it on every row, after the readers that stay on the host and before
//! the file and the webhook. A row comes out of it sanitized, or the step
//! has failed and says so (`StepFailure`): the row is then not written or
//! sent, and capture stops. No row leaves as captured in its place.

use crate::model_api;
use anyhow::{anyhow, bail, Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Once;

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

/// Moves with any change to what a text rule finds, since that changes what
/// leaves a host. The package's `TEXT_RULES_VERSION`.
// No record names the rules it passed, so only a test reads this: it holds
// the shared vectors to this version.
#[cfg_attr(not(test), allow(dead_code))]
pub const TEXT_RULES_VERSION: u32 = 1;

/// The kinds of value a text rule finds, the package's `KINDS`: a vendor's
/// key, and four kinds of a person's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Key,
    Email,
    Phone,
    Ssn,
    Card,
}

impl Kind {
    pub const ALL: [Kind; 5] = [Kind::Key, Kind::Email, Kind::Phone, Kind::Ssn, Kind::Card];

    /// The kind as the package spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Key => "key",
            Kind::Email => "email",
            Kind::Phone => "phone",
            Kind::Ssn => "ssn",
            Kind::Card => "card",
        }
    }

    /// The kind a word names, or `None` for a word that names none.
    // The shared vectors name a kind by its word, and only the tests that
    // run them read one.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn parse(word: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|kind| kind.as_str() == word)
    }
}

/// The shapes a vendor's key is written in, as text. The package reads the
/// same file, so the two sides hold one list.
const KEY_SHAPES: &str = include_str!("../python/rail_sanitize/key-shapes.json");

#[derive(Deserialize)]
struct KeyShapes {
    shapes: Vec<String>,
}

// Every rule reads ASCII and names its characters one by one, with no `\d`,
// `\w`, `\s` or `\b` and no flag. This crate and Python's `re` then read each
// expression alike. The crate is built without its Unicode tables, so an
// expression that asks for one does not compile here.

/// A word of a marker: lower-case words joined by hyphens.
const WORD_PATTERN: &str = "[a-z]+(?:-[a-z]+)*";

/// An email address: letters, digits and `._%+-`, an `@`, dotted labels, and
/// a last label of two letters or more.
const EMAIL_PATTERN: &str = r"[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}";

/// A North American number in three groups, `415-555-0132` or
/// `(415) 555 0132`, with `+1` or `1` in front or not. The first two groups
/// each begin with 2 to 9. Between the groups stands a space, a dash or a
/// dot, and unless the first group is in brackets one of the two is a dash or
/// a dot: three groups with only spaces between them are also how three
/// counts in a row are written.
const PHONE_GROUPS_PATTERN: &str = concat!(
    r"(?:\+1[ .-]?|1[ .-])?",
    r"(?:\([2-9][0-9]{2}\)[ .-]?[2-9][0-9]{2}[ .-]",
    r"|[2-9][0-9]{2}(?:[.-][2-9][0-9]{2}[ .-]|[ ][2-9][0-9]{2}[.-]))",
    r"[0-9]{4}",
);

/// An international number is `+` and this many digits (ITU-T E.164 allows
/// 15).
const PHONE_PLUS_DIGITS: (usize, usize) = (8, 15);
const PHONE_SEPARATORS: &[u8] = b" .-";

/// A US social security number, `nnn-nn-nnnn`, with its dashes.
const SSN_PATTERN: &str = "[0-9]{3}-[0-9]{2}-[0-9]{4}";

/// A card number has this many digits (ISO/IEC 7812 allows 19).
const CARD_DIGITS: (usize, usize) = (13, 19);
const CARD_SEPARATORS: &[u8] = b" -";
/// Every group of a card number but its last has this many digits or more,
/// as the networks print them: 4-4-4-4, 4-6-5, 4-6-4. A row of shorter
/// numbers is a list, and one such row in ten would pass the check.
const CARD_GROUP_DIGITS: usize = 4;

/// Where a value stands in a string, as byte offsets: its start, and the
/// offset after its end. Every rule finds ASCII, so both are character
/// boundaries.
type Place = (usize, usize);

/// Whether the byte at `index` is a digit. False past the end, so it also
/// says whether a number goes on past a place.
fn digit_at(bytes: &[u8], index: usize) -> bool {
    bytes.get(index).is_some_and(u8::is_ascii_digit)
}

fn digit_before(bytes: &[u8], index: usize) -> bool {
    index > 0 && bytes[index - 1].is_ascii_digit()
}

fn letter_at(bytes: &[u8], index: usize) -> bool {
    bytes.get(index).is_some_and(u8::is_ascii_alphabetic)
}

fn letter_before(bytes: &[u8], index: usize) -> bool {
    index > 0 && bytes[index - 1].is_ascii_alphabetic()
}

/// Whether the digits at `index` are the fraction of a decimal number: a `.`
/// stands right before them, and right before that a digit or nothing. A
/// text is read in the pieces its markers cut it into, so nothing stands
/// before a `.` that follows a marker. A number that was replaced there
/// leaves its fraction a fraction, and the text reads the same again.
fn fraction_at(bytes: &[u8], index: usize) -> bool {
    index >= 1 && bytes[index - 1] == b'.' && (index == 1 || bytes[index - 2].is_ascii_digit())
}

/// The rules that find a value in free text, built once. A record's strings
/// then go through `sanitize_text` one by one.
pub struct TextRules {
    marker: Regex,
    key_shapes: Vec<Regex>,
    email: Regex,
    phone_groups: Regex,
    ssn: Regex,
    // The rules that do not read a value while a letter or a digit stands
    // right in front of it, each as it reads one at the start of a string.
    key_shapes_here: Vec<Regex>,
    phone_groups_here: Regex,
    ssn_here: Regex,
    /// A rule made to fail on a string that holds a word. The tests of what
    /// happens when a rule cannot run need one that cannot, and no string
    /// makes a real one fail.
    #[cfg(test)]
    fails: Option<(Kind, &'static str)>,
}

impl TextRules {
    /// The rules, with the key shapes the build holds from
    /// `key-shapes.json`. An error says the list, or an expression, cannot be
    /// read: a list with no shape would find no key and say nothing.
    pub fn new() -> Result<TextRules> {
        TextRules::with_key_shapes(KEY_SHAPES)
    }

    fn with_key_shapes(file: &str) -> Result<TextRules> {
        let file: KeyShapes =
            serde_json::from_str(file).context("key-shapes.json does not list key shapes")?;
        if file.shapes.is_empty() {
            bail!("key-shapes.json lists no shape");
        }
        let mut key_shapes = Vec::with_capacity(file.shapes.len());
        let mut key_shapes_here = Vec::with_capacity(file.shapes.len());
        for shape in &file.shapes {
            // Not right after a letter or a digit: that is what keeps
            // `risk-management` from being read as an `sk-` key. The crate
            // has no look-behind, so the expression reads the character in
            // front, or the start of the string, and the key is its group.
            let anchored = format!("(?:^|[^A-Za-z0-9])({shape})");
            key_shapes.push(Regex::new(&anchored).context("a key shape does not compile")?);
            key_shapes_here.push(here(shape).context("a key shape does not compile")?);
        }
        let tag = TAG_BYTES * 2;
        let marker =
            format!(r"\[redacted:{WORD_PATTERN}\]|\[pseudonym:{WORD_PATTERN}:[0-9a-f]{{{tag}}}\]");
        Ok(TextRules {
            marker: Regex::new(&marker).context("the marker's shape does not compile")?,
            key_shapes,
            email: Regex::new(EMAIL_PATTERN).context("the email rule does not compile")?,
            phone_groups: Regex::new(PHONE_GROUPS_PATTERN)
                .context("the phone rule does not compile")?,
            ssn: Regex::new(SSN_PATTERN).context("the social security rule does not compile")?,
            key_shapes_here,
            phone_groups_here: here(PHONE_GROUPS_PATTERN)
                .context("the phone rule does not compile")?,
            ssn_here: here(SSN_PATTERN).context("the social security rule does not compile")?,
            #[cfg(test)]
            fails: None,
        })
    }

    /// `text` with a marker over each value of `kinds` the rules find:
    /// `[redacted:credential]` over a vendor's key, `[redacted:person]` over
    /// an email address, a phone number, a US social security number or a
    /// card number. With no kind, `text` comes back as it is.
    ///
    /// A marker already in `text` is left as it is, and sanitizing what this
    /// returns changes nothing.
    ///
    /// A rule finds a value by how it is written. A number is found only
    /// where it is not part of a longer run of digits.
    pub fn sanitize_text(&self, text: &str, kinds: &[Kind]) -> String {
        if kinds.is_empty() {
            return text.to_string();
        }
        // A marker already in the string is left as it is, and no rule reads
        // into one: a pseudonym's tag can be sixteen digits.
        let mut out = String::with_capacity(text.len());
        let mut position = 0;
        for marker in self.marker.find_iter(text) {
            self.sanitize_between_markers(&text[position..marker.start()], kinds, &mut out);
            out.push_str(marker.as_str());
            position = marker.end();
        }
        self.sanitize_between_markers(&text[position..], kinds, &mut out);
        out
    }

    /// Adds to `out` the `text`, which holds no marker, with a marker over
    /// each place a rule of `kinds` finds.
    fn sanitize_between_markers(&self, text: &str, kinds: &[Kind], out: &mut String) {
        let mut found: Vec<(usize, usize, bool)> = Vec::new();
        for &kind in kinds {
            // Noted for as long as the rule runs, so a failure can name it.
            RULE.set(Some(kind));
            #[cfg(test)]
            self.fail_if_told(kind, text);
            let places = match kind {
                Kind::Key => self.key_places(text),
                Kind::Email => self.email_places(text),
                Kind::Phone => self.phone_places(text),
                Kind::Ssn => self.ssn_places(text),
                Kind::Card => card_places(text),
            };
            let key = kind == Kind::Key;
            found.extend(places.into_iter().map(|(start, end)| (start, end, key)));
        }
        RULE.set(None);
        // Places that overlap are one place. It is a credential if any of
        // them was a key, since that is the reading that matters most to
        // whoever meets the marker.
        found.sort_unstable();
        let mut merged: Vec<(usize, usize, bool)> = Vec::new();
        for (start, end, key) in found {
            match merged.last_mut() {
                Some(before) if start < before.1 => {
                    before.1 = before.1.max(end);
                    before.2 |= key;
                }
                _ => merged.push((start, end, key)),
            }
        }
        let class = |key| {
            if key {
                Class::Credential
            } else {
                Class::Person
            }
        };
        let mut position = 0;
        for (index, &(start, end, key)) in merged.iter().enumerate() {
            out.push_str(&text[position..start]);
            out.push_str(&removed(class(key)));
            // A value can stand right against the one before it. It was not
            // read above, since a letter or a digit stood in front of it, and
            // it would be read in the result, where a marker does. So it is
            // read here, as far as the next place, and whatever stands
            // against it in turn. That is what makes sanitizing a result
            // again change nothing.
            let limit = merged.get(index + 1).map_or(text.len(), |next| next.0);
            let mut end = end;
            while let Some((length, key)) = self.place_here(&text[end..limit], kinds) {
                out.push_str(&removed(class(key)));
                end += length;
            }
            position = end;
        }
        out.push_str(&text[position..]);
    }

    /// The value of `kinds` at the start of `piece`: how long it is and
    /// whether it is a key, or `None`. Where two rules each read one there,
    /// the two are one place.
    fn place_here(&self, piece: &str, kinds: &[Kind]) -> Option<(usize, bool)> {
        let bytes = piece.as_bytes();
        let mut length = 0;
        let mut key = false;
        for &kind in kinds {
            RULE.set(Some(kind));
            let found = match kind {
                Kind::Key => self
                    .key_shapes_here
                    .iter()
                    .filter_map(|shape| shape.find(piece))
                    .map(|found| found.end())
                    .max(),
                Kind::Phone => self
                    .phone_groups_here
                    .find(piece)
                    .map(|found| found.end())
                    .filter(|&end| !digit_at(bytes, end)),
                Kind::Ssn => self
                    .ssn_here
                    .find(piece)
                    .map(|found| found.end())
                    .filter(|&end| ssn_issued(bytes) && !digit_at(bytes, end)),
                Kind::Card => card_here(bytes),
                // An email address and a `+` number are read whatever stands
                // in front of them, so none is left to read here.
                Kind::Email => None,
            };
            if let Some(found) = found.filter(|&found| found > 0) {
                length = length.max(found);
                key |= kind == Kind::Key;
            }
        }
        RULE.set(None);
        (length > 0).then_some((length, key))
    }

    #[cfg(test)]
    fn fail_if_told(&self, kind: Kind, text: &str) {
        if let Some((rule, word)) = self.fails {
            // The message holds the text, as a real one can: a string cut
            // inside a character is quoted by the panic that reports it.
            assert!(rule != kind || !text.contains(word), "cannot read {text}");
        }
    }

    fn key_places(&self, text: &str) -> Vec<Place> {
        let mut places = Vec::new();
        // Each shape is looked for on its own, so one shape's key never
        // hides another's that starts inside it.
        for shape in &self.key_shapes {
            let mut position = 0;
            while let Some(key) = shape
                .captures_at(text, position)
                .and_then(|found| found.get(1))
            {
                // A place of no characters is no key. A shape that could
                // find one would find it between any two characters, and
                // again in every result.
                if !key.is_empty() {
                    places.push((key.start(), key.end()));
                }
                // The key's last character may be the one in front of the
                // next key, so the search goes on from it, and always from
                // further on than the last one did.
                position = key.end().saturating_sub(1).max(position + 1);
                if position > text.len() {
                    break;
                }
            }
        }
        places
    }

    fn email_places(&self, text: &str) -> Vec<Place> {
        self.email
            .find_iter(text)
            .map(|found| (found.start(), found.end()))
            .collect()
    }

    fn phone_places(&self, text: &str) -> Vec<Place> {
        let mut places = self.phone_groups_places(text);
        places.extend(phone_plus_places(text));
        places
    }

    fn phone_groups_places(&self, text: &str) -> Vec<Place> {
        let bytes = text.as_bytes();
        let mut places = Vec::new();
        let mut position = 0;
        while let Some(found) = self.phone_groups.find_at(text, position) {
            let (start, end) = (found.start(), found.end());
            // Not part of a longer run of digits. A bracket or a `+` in
            // front already stands between the number and whatever came
            // before it.
            if (digit_at(bytes, start) && digit_before(bytes, start)) || digit_at(bytes, end) {
                position = start + 1;
            } else {
                places.push((start, end));
                position = end;
            }
        }
        places
    }

    fn ssn_places(&self, text: &str) -> Vec<Place> {
        let bytes = text.as_bytes();
        let mut places = Vec::new();
        let mut position = 0;
        while let Some(found) = self.ssn.find_at(text, position) {
            let (start, end) = (found.start(), found.end());
            if ssn_issued(&bytes[start..]) && !digit_before(bytes, start) && !digit_at(bytes, end) {
                places.push((start, end));
                position = end;
            } else {
                position = start + 1;
            }
        }
        places
    }
}

/// The expression that reads `pattern` at the start of a string and nowhere
/// else.
fn here(pattern: &str) -> Result<Regex, regex::Error> {
    Regex::new(&format!("^(?:{pattern})"))
}

/// Whether the social security number at the start of `number` is outside
/// the ranges that are never issued: a number in one of them is some other
/// number written the same way.
fn ssn_issued(number: &[u8]) -> bool {
    let (area, group, serial) = (&number[..3], &number[4..6], &number[7..11]);
    area != b"000" && area != b"666" && area[0] != b'9' && group != b"00" && serial != b"0000"
}

/// `+` and 8 to 15 digits, bare or in groups with one space, dash or dot
/// between them. Where more groups follow than a number has digits, the
/// number is the groups that fit: a number is often followed by another.
fn phone_plus_places(text: &str) -> Vec<Place> {
    let (least, most) = PHONE_PLUS_DIGITS;
    let bytes = text.as_bytes();
    let mut places = Vec::new();
    let mut from = 0;
    while let Some(offset) = text[from..].find('+') {
        let plus = from + offset;
        let mut index = plus + 1;
        let mut end = plus;
        let mut count = 0;
        // A country code does not begin with 0.
        if digit_at(bytes, index) && bytes[index] != b'0' {
            loop {
                let mut stop = index;
                while digit_at(bytes, stop) {
                    stop += 1;
                }
                if count + (stop - index) > most {
                    break;
                }
                count += stop - index;
                end = stop;
                if stop < bytes.len()
                    && PHONE_SEPARATORS.contains(&bytes[stop])
                    && digit_at(bytes, stop + 1)
                {
                    index = stop + 1;
                } else {
                    break;
                }
            }
        }
        if count >= least {
            places.push((plus, end));
            from = end;
        } else {
            from = plus + 1;
        }
    }
    places
}

/// The check digit every card network's numbers carry: from the right, every
/// second digit is doubled, and the digits of the results add up to a
/// multiple of ten. One number in ten passes by chance.
fn luhn(digits: &[u8]) -> bool {
    let mut total = 0u32;
    for (offset, character) in digits.iter().rev().enumerate() {
        let mut digit = u32::from(character - b'0');
        if offset % 2 == 1 {
            digit *= 2;
            if digit > 9 {
                digit -= 9;
            }
        }
        total += digit;
    }
    total.is_multiple_of(10)
}

/// Whether a number begins as a card network's do: with 3, 4, 5 or 6, or
/// with 2221 to 2720, which is Mastercard's second range.
fn card_start(digits: &[u8]) -> bool {
    matches!(digits[0], b'3'..=b'6') || (b"2221"[..] <= digits[..4] && digits[..4] <= b"2720"[..])
}

/// How long the card number is whose first group is the run of digits at
/// the start of `bytes`, or `None`.
///
/// A card number is 13 to 19 digits, bare or in groups with one space or one
/// dash between them, that pass the check and begin as a card's do. A group
/// is a whole run of digits, and the number touches no letter: the digits
/// inside an identifier or a hash are not a number anyone wrote. Nor is the
/// fraction of a decimal number, which `card_places` leaves out: a float is
/// printed with 16 or 17 digits there. Where more
/// groups follow than a card has digits, the number is the longest run of
/// groups that is one: an expiry date or a security code is often written
/// right after it.
fn card_here(bytes: &[u8]) -> Option<usize> {
    let (least, most) = CARD_DIGITS;
    // Every run of groups from this one that a card could be, shortest
    // first, as (where it ends, how many of `digits` it has).
    let mut candidates: Vec<(usize, usize)> = Vec::new();
    let mut digits: Vec<u8> = Vec::new();
    let mut start = 0;
    while digit_at(bytes, start) {
        let mut end = start;
        while digit_at(bytes, end) {
            end += 1;
        }
        if digits.len() + (end - start) > most {
            break;
        }
        digits.extend_from_slice(&bytes[start..end]);
        if digits.len() >= least && !letter_at(bytes, end) {
            candidates.push((end, digits.len()));
        }
        if end - start >= CARD_GROUP_DIGITS
            && bytes
                .get(end)
                .is_some_and(|separator| CARD_SEPARATORS.contains(separator))
            && digit_at(bytes, end + 1)
        {
            start = end + 1;
        } else {
            break;
        }
    }
    candidates
        .iter()
        .rev()
        .find(|(_, count)| card_start(&digits[..*count]) && luhn(&digits[..*count]))
        .map(|(end, _)| *end)
}

fn card_places(text: &str) -> Vec<Place> {
    let bytes = text.as_bytes();
    let mut places = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if !bytes[index].is_ascii_digit() {
            index += 1;
            continue;
        }
        // A run of digits starts here.
        let found = if letter_before(bytes, index) || fraction_at(bytes, index) {
            None
        } else {
            card_here(&bytes[index..])
        };
        match found {
            Some(length) => {
                places.push((index, index + length));
                index += length;
            }
            None => {
                while digit_at(bytes, index) {
                    index += 1;
                }
            }
        }
    }
    places
}

// ── the settings and the policy ─────────────────────────────────────────────

/// Sanitization is on unless this variable says `off`. Not set and empty are
/// the same: a compose file passes an empty value for a variable its `.env`
/// leaves out.
pub const SWITCH_ENV: &str = "RAIL_SANITIZE";

/// An operator's own file, laid over the default policy member by member:
/// the one this variable names, else the one at `OPERATOR_POLICY_PATH` if a
/// file is there.
pub const POLICY_ENV: &str = "RAIL_SANITIZE_POLICY_FILE";
pub const OPERATOR_POLICY_PATH: &str = "/etc/rail/sanitize.json";

/// The default policy: what each class does on a host whose operator has
/// written nothing. It is the file the scanner ships beside its module, built
/// in, so the capture and the scanner hold one file.
const DEFAULT_POLICY: &str = include_str!("../tools/scan/sanitize.default.json");
const DEFAULT_SOURCE: &str = "the default policy";

/// The member a policy file names a key of the operator's own in. A file
/// that has it is refused (`names_no_key`).
const KEY_MEMBER: &str = "key_ref";

/// The member that turns the record step off, and the one setting it has.
const RECORD_STEP_MEMBER: &str = "free_text_detection";
const RECORD_STEP_SETTING: &str = "enabled";

/// The members a policy file has. The capture acts on `classes.person` and
/// `free_text_detection`; the rest are checked as the scanner checks them,
/// so a file that stops one of the two stops the other.
const POLICY_KEYS: [&str; 7] = [
    "schema_version",
    "classes",
    "headers",
    "fields",
    "bodies",
    "lookup_file",
    RECORD_STEP_MEMBER,
];

/// What a policy does with a value of one class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Keep,
    Remove,
    Pseudonym,
}

impl Action {
    const ALL: [Action; 3] = [Action::Keep, Action::Remove, Action::Pseudonym];

    /// The action as a policy file spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Keep => "keep",
            Action::Remove => "remove",
            Action::Pseudonym => "pseudonym",
        }
    }

    fn parse(word: &str) -> Option<Action> {
        Action::ALL
            .into_iter()
            .find(|action| action.as_str() == word)
    }
}

/// What a file may set a class to, in the order an error lists them. A
/// credential is always removed. A person's name, email, number or date is
/// never replaced: anyone can try every possible value of one against its
/// tag, so a pseudonym of it hides nothing. A query string can hold such a
/// value too.
fn allowed(class: Class) -> &'static [Action] {
    match class {
        Class::Credential => &[Action::Remove],
        Class::Person | Class::Query => &[Action::Keep, Action::Remove],
        Class::Account | Class::PathUser => &[Action::Keep, Action::Pseudonym, Action::Remove],
    }
}

/// One loaded policy, as the capture reads it.
#[derive(Debug)]
pub struct Policy {
    actions: Actions,
    /// A short name for the part of the policy that decides what a bundle
    /// carries, made as the scanner makes it (`policy_version` there).
    // No record names the policy it passed, so only the tests read this:
    // they hold it equal to the scanner's for one file.
    #[cfg_attr(not(test), allow(dead_code))]
    pub policy_version: String,
    /// Whether the record step is on, which it is unless the policy's
    /// `free_text_detection.enabled` is false.
    pub record_step: bool,
    /// Where the policy came from, for the line a process writes as it
    /// starts.
    pub source: String,
    /// The members of the operator's file this RailMon does not know. A
    /// newer file on an older RailMon: stopping on one would take a host's
    /// sanitization down over a member that does not concern it.
    pub ignored: Vec<String>,
}

impl Policy {
    /// The policy this process runs under, or `None` where sanitization is
    /// off (`RAIL_SANITIZE=off`). Off is taken as written: an operator's file
    /// is then not read, so it neither applies nor stops anything.
    ///
    /// On, the default policy is in force, with the operator's file laid
    /// over it: the file `RAIL_SANITIZE_POLICY_FILE` names, else the one at
    /// `operator_path` if a file is there. A setting that is not one of its
    /// values, a file that is named and missing, and one that cannot be read
    /// or fails a check are all errors: a typing mistake must not turn into
    /// records that leave as captured.
    ///
    /// `lookup` reads one variable of the environment.
    pub fn load(
        lookup: impl Fn(&str) -> Option<OsString>,
        operator_path: &Path,
    ) -> Result<Option<Policy>> {
        if !switched_on(&lookup)? {
            return Ok(None);
        }
        let Some(path) = policy_file(&lookup, operator_path) else {
            return policy(None).map(Some);
        };
        let loaded = std::fs::read(&path)
            .map_err(|error| anyhow!("cannot be read ({error})"))
            .and_then(|data| policy(Some(&data)));
        match loaded {
            Ok(mut policy) => {
                policy.source = format!("{}, over {DEFAULT_SOURCE}", path.display());
                Ok(Some(policy))
            }
            Err(error) => bail!("{}: {error:#}", path.display()),
        }
    }

    /// What the policy does with a value of `class`.
    pub fn action(&self, class: Class) -> Action {
        self.actions[class.as_str()]
    }
}

/// What the capture says once as it starts, for `policy` as `Policy::load`
/// returned it: whether sanitization is on, where the policy in force came
/// from, and whether the record step is on. With sanitization off it names an
/// operator's policy file that is there and not in force.
pub fn start_line(
    policy: Option<&Policy>,
    lookup: impl Fn(&str) -> Option<OsString>,
    operator_path: &Path,
) -> String {
    match policy {
        None => {
            let line =
                format!("sanitization is off ({SWITCH_ENV}=off): records leave as captured");
            match policy_file(&lookup, operator_path) {
                Some(path) => format!(
                    "{line}; the policy file {} is not in force",
                    path.display()
                ),
                None => line,
            }
        }
        Some(policy) if policy.record_step => format!(
            "sanitization is on; policy: {}; the record step is on: the text of a model conversation is sanitized before a record is written or sent",
            policy.source
        ),
        Some(policy) => format!(
            "sanitization is on; policy: {}; the record step is off ({RECORD_STEP_MEMBER}.{RECORD_STEP_SETTING} is false): records leave as captured",
            policy.source
        ),
    }
}

/// What the collector says when it is started in raw mode with the record
/// step on, which it refuses (`main.rs`). It names both settings that turn
/// the step off.
pub fn raw_mode_refusal() -> String {
    format!(
        "--mode raw writes each captured event as it is, and the sanitizer's record step is on: \
         raw mode does not run while it is. To run it, turn the record step off \
         ({RECORD_STEP_MEMBER}.{RECORD_STEP_SETTING}: false in the sanitization policy file) \
         or sanitization off ({SWITCH_ENV}=off)"
    )
}

/// A setting without the white space around it, as Python's `str.strip`
/// leaves it: the scanner reads the same variables.
fn stripped(value: &str) -> &str {
    value.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

/// Whether sanitization is on, which it is unless `RAIL_SANITIZE` says `off`.
/// Anything but `on`, `off` or nothing is an error: a misspelt `off` must not
/// read as on without a word, nor a misspelt `on` as anything at all.
fn switched_on(lookup: &impl Fn(&str) -> Option<OsString>) -> Result<bool> {
    let value = lookup(SWITCH_ENV).unwrap_or_default();
    match value.to_str().map(stripped) {
        Some("" | "on") => Ok(true),
        Some("off") => Ok(false),
        // The value is not repeated: set by mistake, it may be a secret
        // meant for another variable.
        _ => bail!("{SWITCH_ENV} must be on, off or not set"),
    }
}

/// The operator's policy file, or `None` where there is none: the variable is
/// not set and `operator_path` holds no file.
fn policy_file(
    lookup: &impl Fn(&str) -> Option<OsString>,
    operator_path: &Path,
) -> Option<PathBuf> {
    let named = lookup(POLICY_ENV)
        .map(|value| match value.to_str() {
            Some(text) => OsString::from(stripped(text)),
            None => value,
        })
        .filter(|value| !value.is_empty());
    match named {
        Some(named) => Some(PathBuf::from(named)),
        // A link that leads nowhere is a file that is there: it is read, and
        // that fails.
        None => std::fs::symlink_metadata(operator_path)
            .is_ok()
            .then(|| operator_path.to_path_buf()),
    }
}

fn object(data: &[u8]) -> Result<Map<String, Value>> {
    match serde_json::from_slice(data) {
        Ok(Value::Object(document)) => Ok(document),
        Ok(_) => bail!("the file must hold one JSON object"),
        Err(_) => bail!("the file is not JSON"),
    }
}

fn schema_version(document: &Map<String, Value>) -> Result<&str> {
    document
        .get("schema_version")
        .and_then(Value::as_str)
        .filter(|version| {
            version.strip_prefix("1.").is_some_and(|minor| {
                !minor.is_empty() && minor.bytes().all(|digit| digit.is_ascii_digit())
            })
        })
        .context(r#"schema_version must be "1.<n>""#)
}

/// The action a file names for each class it names, each one checked against
/// what its class allows.
fn class_actions(document: &Map<String, Value>) -> Result<Vec<(Class, Action)>> {
    let classes = match document.get("classes") {
        None => return Ok(Vec::new()),
        Some(Value::Object(classes)) => classes,
        Some(_) => bail!("classes must be an object of class: action"),
    };
    let mut actions = Vec::with_capacity(classes.len());
    for (word, action) in classes {
        let Some(class) = Class::parse(word) else {
            // Not ignored like an unknown member: the operator asked for a
            // kind of value to be hidden, and it would leave as it is.
            bail!("classes: {word:?} is not a class this RailMon acts on");
        };
        let action = action
            .as_str()
            .and_then(Action::parse)
            .filter(|action| allowed(class).contains(action));
        let Some(action) = action else {
            let allowed: Vec<&str> = allowed(class)
                .iter()
                .map(|action| action.as_str())
                .collect();
            bail!("classes.{word}: must be one of {}", allowed.join(", "));
        };
        actions.push((class, action));
    }
    Ok(actions)
}

fn login_classes_together(actions: &Actions) -> Result<()> {
    let kept = |class: Class| actions.get(class.as_str()) == Some(&Action::Keep);
    if kept(Class::Account) != kept(Class::PathUser) {
        // A login name is also the user segment of its home path. With one
        // class kept and the other not, the value left in place shows what
        // the marker beside it stands for.
        bail!("classes: account and path-user are kept together or not at all");
    }
    Ok(())
}

fn names_no_key(document: &Map<String, Value>) -> Result<()> {
    if document.contains_key(KEY_MEMBER) {
        // Not ignored like a member this RailMon does not know: a pseudonym
        // is made with no key, and whoever wrote this one would go on
        // believing theirs keeps the names behind the tags.
        bail!(
            "{KEY_MEMBER}: this RailMon reads no key, and a pseudonym is a hash made without one; \
             take the member out of the file"
        );
    }
    Ok(())
}

/// Whether the record step is on: it is unless `free_text_detection.enabled`
/// is false. The member is an object where a file has it, and the setting is
/// true or false where the member has it.
fn record_step(document: &Map<String, Value>) -> Result<bool> {
    let member = match document.get(RECORD_STEP_MEMBER) {
        None => return Ok(true),
        Some(Value::Object(member)) => member,
        Some(_) => bail!("{RECORD_STEP_MEMBER} must be an object"),
    };
    match member.get(RECORD_STEP_SETTING) {
        None => Ok(true),
        Some(Value::Bool(enabled)) => Ok(*enabled),
        Some(_) => bail!("{RECORD_STEP_MEMBER}.{RECORD_STEP_SETTING} must be true or false"),
    }
}

/// A `policy_version` keeps the first 6 bytes of the SHA-256, 12 hexadecimal
/// characters.
const POLICY_VERSION_BYTES: usize = 6;

/// The scanner's `policy_version`: the SHA-256, first 12 hex, of the
/// canonical JSON of `schema_version` and the action in force for each
/// class. So a file that restates a default and one that leaves it out are
/// one policy.
fn policy_version(schema_version: &str, actions: &Actions) -> Result<String> {
    // Canonical as Python's `json.dumps(sort_keys=True, separators=(",",
    // ":"))` writes it: the members in the order of their names, which is
    // the order of this struct's fields and of the map's keys.
    #[derive(Serialize)]
    struct Canonical<'a> {
        classes: BTreeMap<&'static str, &'static str>,
        schema_version: &'a str,
    }
    let canonical = serde_json::to_string(&Canonical {
        classes: actions
            .iter()
            .map(|(class, action)| (*class, action.as_str()))
            .collect(),
        schema_version,
    })
    .context("writing the policy's canonical form")?;
    Ok(hex(
        &Sha256::digest(canonical.as_bytes())[..POLICY_VERSION_BYTES]
    ))
}

type Actions = BTreeMap<&'static str, Action>;

/// The default policy, as a document and as the action it names for each
/// class. It is held to the rules an operator's file is, and has to name an
/// action for every class. It is part of the build, so a failure here is a
/// broken build, and that must not be an unsanitized one either.
fn default_policy(text: &str) -> Result<(Map<String, Value>, Actions)> {
    let read = || {
        let document = object(text.as_bytes())?;
        names_no_key(&document)?;
        schema_version(&document)?;
        let actions: Actions = class_actions(&document)?
            .into_iter()
            .map(|(class, action)| (class.as_str(), action))
            .collect();
        if let Some(missing) = Class::ALL
            .iter()
            .find(|class| !actions.contains_key(class.as_str()))
        {
            bail!("classes: no action for {}", missing.as_str());
        }
        login_classes_together(&actions)?;
        record_step(&document)?;
        Ok((document, actions))
    };
    read().map_err(|error: anyhow::Error| anyhow!("{DEFAULT_SOURCE}: {error:#}"))
}

/// The policy in force: the default policy, with an operator's file laid
/// over it where `data` holds one, checked. An error names the member at
/// fault.
fn policy(data: Option<&[u8]>) -> Result<Policy> {
    let (mut document, mut actions) = default_policy(DEFAULT_POLICY)?;
    let mut ignored = Vec::new();
    if let Some(data) = data {
        let operator = object(data)?;
        names_no_key(&operator)?;
        ignored = operator
            .keys()
            .filter(|name| !POLICY_KEYS.contains(&name.as_str()))
            .cloned()
            .collect();
        ignored.sort();
        schema_version(&operator)?;
        // A class the operator's file does not name keeps the default
        // policy's action. Any other member it has replaces the default's.
        for (class, action) in class_actions(&operator)? {
            actions.insert(class.as_str(), action);
        }
        document.extend(operator);
    }
    login_classes_together(&actions)?;

    match document.get("lookup_file") {
        None | Some(Value::Null) => {}
        // A relative path would be another file from every working
        // directory. The capture writes no lookup file; the scanner does,
        // and stops on this.
        Some(Value::String(path)) if Path::new(path).is_absolute() => {}
        Some(_) => bail!("lookup_file must be an absolute path"),
    }

    Ok(Policy {
        policy_version: policy_version(schema_version(&document)?, &actions)?,
        record_step: record_step(&document)?,
        actions,
        source: DEFAULT_SOURCE.to_string(),
        ignored,
    })
}

// ── the record step ─────────────────────────────────────────────────────────

/// The members a model API puts what people and the model write in: a
/// message, a system prompt, a tool's result, a reply. The value is text
/// where it is a string, and so is each string in it where it is a list.
/// None of them is a member RailDash keys a row on.
const TEXT_MEMBERS: [&str; 7] = [
    "text",
    "content",
    "thinking",
    "system",
    "instructions",
    "prompt",
    "output",
];

/// At the top of a body `input` is text as well: the conversation a
/// Responses API request sends.
const TOP_TEXT_MEMBER: &str = "input";

/// A tool call's arguments are the member of one of these names that is an
/// object. Nothing under it is text: RailDash keys a row on what an argument
/// holds, and a recipient's address or number is what a `to` holds.
const ARGUMENT_MEMBERS: [&str; 3] = ["input", "arguments", "args"];

/// The tool definitions at the top of a model request. They are not read:
/// they are structure, and RailDash learns tool schemas from them.
const TOOLS_MEMBER: &str = "tools";

/// A string longer than this, made only of the characters base64 uses, is
/// encoded data: an image, an encrypted block. It is not read, since a key's
/// shape turns up in one by chance.
const ENCODED_OVER: usize = 256;

/// What is looked for in a string that is not text.
const KEY_ALONE: [Kind; 1] = [Kind::Key];

/// The record step. `sanitize` is given every row on its way out, and hands
/// back a changed one for a conversation with a model.
///
/// Whether a row is one is `model_conversation`'s to say. Of such a row the
/// step reads the request, and a reply that was not streamed:
///
/// - A body the capture parsed is read string by string. Every string is
///   checked for a vendor's key, but for what a request's `tools` holds and
///   a string of encoded data (`encoded`), which are not read. The strings a
///   model API uses for what people and the model write (`TEXT_MEMBERS`) are
///   also checked for an email address, a phone number, a US social security
///   number and a card number, unless they stand in a tool call's arguments
///   or the policy keeps a person's values (`person: keep`).
/// - A request the capture cut short is not JSON any more, and the row
///   carries it as text. It is read as one text, for every kind that is
///   looked for in text, where it begins as a JSON object does.
/// - Any other body is left as captured: a streamed reply, a reply that did
///   not parse, a body that is not JSON, and a whole request the pipeline
///   could not parse.
///
/// A row whose request the pipeline dropped has a reply alone, and that
/// reply is read as any other is.
///
/// Nothing else in the row changes: no key, no number, no header, and no
/// member is added. Nothing is remembered from one row to the next.
///
/// A row the step is not meant to change is not a failure. A failure is the
/// step not finishing a row it reads (`StepFailure`), and then nothing of
/// that row may leave.
pub struct TextSanitizer {
    rules: TextRules,
    /// The kinds looked for in text: all five, or a key alone where the
    /// policy keeps a person's values.
    text_kinds: &'static [Kind],
}

impl TextSanitizer {
    /// The step for `policy`, with every rule built. An error says a rule
    /// cannot be built, and the step does not run without all of them.
    pub fn new(policy: &Policy) -> Result<TextSanitizer> {
        let text_kinds: &'static [Kind] = if policy.action(Class::Person) == Action::Keep {
            &KEY_ALONE
        } else {
            &Kind::ALL
        };
        Ok(TextSanitizer {
            rules: TextRules::new()?,
            text_kinds,
        })
    }

    /// The step with one rule made to fail on a string that holds `word`.
    #[cfg(test)]
    pub(crate) fn failing(policy: &Policy, rule: Kind, word: &'static str) -> TextSanitizer {
        let mut step = TextSanitizer::new(policy).unwrap();
        step.rules.fails = Some((rule, word));
        step
    }

    /// `row` as it leaves the host, where it is a conversation with a model.
    /// `Ok(None)` for any other row, which leaves as captured.
    ///
    /// An error says the step did not finish this row, and the caller must
    /// then let nothing of it leave. The rules are code run on text the
    /// monitored agent chose, and the one way they stop short is a panic.
    /// It is caught here, so the caller can still deliver the rows before
    /// this one and end the capture in order.
    pub fn sanitize(&self, row: &Value) -> Result<Option<Value>, StepFailure> {
        IN_STEP.set(true);
        RULE.set(None);
        let outcome = panic::catch_unwind(AssertUnwindSafe(|| self.changed(row)));
        IN_STEP.set(false);
        let rule = RULE.replace(None);
        let place = STOPPED_AT.take();
        // What a panic carries is its message, and a message can quote the
        // text that was being read. It is dropped here unread.
        outcome.map_err(|_message| StepFailure {
            record: record_name(row),
            rule,
            place,
        })
    }

    /// `sanitize`, without the guard around it.
    fn changed(&self, row: &Value) -> Option<Value> {
        let nested = pair_is_under_raw(row);
        let pair = if nested { row.get("raw")? } else { row };
        if !model_conversation(pair) {
            return None;
        }
        let mut changed = row.clone();
        let pair = if nested {
            changed.get_mut("raw")?
        } else {
            &mut changed
        };
        let cut = request_was_cut(pair);
        if let Some(body) = body_mut(pair, "request") {
            self.request_body(body, cut);
        }
        if let Some(body) = body_mut(pair, "response") {
            self.reply_body(body);
        }
        Some(changed)
    }

    /// The body of a request. `cut` says the capture cut the request short.
    fn request_body(&self, body: &mut Value, cut: bool) {
        if let Some(text) = model_api::body_text_mut(body) {
            // A request the pipeline could not parse, carried as text. It is
            // read, as one text, only where the capture cut it. A whole one
            // is left as captured: RailDash parses a text body again, and a
            // whole request that parses there is read member by member, its
            // tools and the arguments of its tool calls among them. A
            // request with a lone surrogate escape is one: `serde_json`
            // refuses it and Python's `json` takes it. In a text the step
            // cannot tell a tool call's arguments from a message, so it
            // would change what RailDash then keys on. One that does not
            // begin as a JSON object is a form or an upload, and is left.
            if cut && text.starts_with('{') {
                let sanitized = self.cut_request(text);
                if sanitized != *text {
                    *text = sanitized;
                }
            }
            return;
        }
        if let Value::Object(members) = body {
            self.top_members(members, true);
        }
    }

    fn reply_body(&self, body: &mut Value) {
        // A streamed reply, or one that did not parse, is carried as text
        // and left as captured. A model streams a few characters at a time,
        // so a value is almost never whole inside one event; its words come
        // back whole in the history of the agent's next request.
        if model_api::body_text(body).is_some() {
            return;
        }
        if let Value::Object(members) = body {
            self.top_members(members, false);
        }
    }

    /// The members at the top of a parsed body. Two are read differently
    /// here than further in: a request's `tools` is not read, and `input` is
    /// text.
    fn top_members(&self, members: &mut Map<String, Value>, request: bool) {
        for (name, member) in members.iter_mut() {
            if request && name == TOOLS_MEMBER {
                continue;
            }
            let arguments = arguments_member(name, member);
            let text = !arguments && (text_member(name) || name == TOP_TEXT_MEMBER);
            self.value(member, text, arguments);
        }
    }

    /// One value of a parsed body, and all it holds. `text` says it is the
    /// value of a text member; `arguments` that it stands inside a tool
    /// call's arguments, where nothing is text.
    fn value(&self, value: &mut Value, text: bool, arguments: bool) {
        match value {
            Value::String(string) => self.string(string, text),
            Value::Array(items) => {
                for item in items {
                    match item {
                        Value::String(string) => self.string(string, text),
                        // Only the strings of a text member's list are text.
                        // What an object in it holds is said by its own
                        // members' names.
                        other => self.value(other, false, arguments),
                    }
                }
            }
            Value::Object(members) => {
                for (name, member) in members.iter_mut() {
                    let arguments = arguments || arguments_member(name, member);
                    let text = !arguments && text_member(name);
                    self.value(member, text, arguments);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    fn string(&self, string: &mut String, text: bool) {
        if encoded(string) {
            return;
        }
        let kinds = if text { self.text_kinds } else { &KEY_ALONE };
        let sanitized = self.rules.sanitize_text(string, kinds);
        if sanitized != *string {
            *string = sanitized;
        }
    }

    /// The text of a request the capture cut short, sanitized as one text.
    ///
    /// It is JSON as it was sent, so a line break inside a message is the two
    /// characters `\n`. The rules are given the text between one JSON escape
    /// and the next, and each escape is put back as it was. A key at the
    /// start of a line is then found, since nothing stands in front of it,
    /// and an escape is never read as part of a value.
    ///
    /// The step cannot tell a message in this text from a tool call's
    /// arguments, and does not need to: RailDash parses a text body again,
    /// and what the capture cut does not parse there either, so it takes no
    /// value from it.
    fn cut_request(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find('\\') {
            self.piece(&rest[..at], &mut out);
            let after = at + escape_length(&rest[at..]);
            out.push_str(&rest[at..after]);
            rest = &rest[after..];
        }
        self.piece(rest, &mut out);
        out
    }

    fn piece(&self, piece: &str, out: &mut String) {
        if !piece.is_empty() {
            out.push_str(&self.rules.sanitize_text(piece, self.text_kinds));
        }
    }
}

thread_local! {
    /// Whether this thread is inside the record step. A panic's message is
    /// kept out of the log while it is (`keep_step_failures_out_of_the_log`).
    static IN_STEP: Cell<bool> = const { Cell::new(false) };
    /// The rule this thread is running, so a failure can name it. It is set
    /// as a rule starts and cleared once the rules of a string are through,
    /// so it still names the rule after a panic inside one.
    static RULE: Cell<Option<Kind>> = const { Cell::new(None) };
    /// Where in the source the step last panicked on this thread.
    static STOPPED_AT: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// The record step did not finish a record. It holds what a log may say of
/// that and nothing of the record's content: no value, and no message of
/// the panic that stopped it.
#[derive(Debug, PartialEq, Eq)]
pub struct StepFailure {
    /// The record, by a name the collector gave it.
    record: String,
    /// The rule that was running, or `None` where the step stopped between
    /// two rules.
    rule: Option<Kind>,
    /// The place in the source, where the process keeps it
    /// (`keep_step_failures_out_of_the_log`).
    place: Option<String>,
}

impl std::fmt::Display for StepFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "the record step could not sanitize {}: ", self.record)?;
        match self.rule {
            Some(rule) => write!(out, "its {} rule failed", rule.as_str())?,
            None => write!(out, "it failed outside its rules")?,
        }
        if let Some(place) = &self.place {
            write!(out, " at {place}")?;
        }
        write!(out, "; the record was not written or sent")
    }
}

impl std::error::Error for StepFailure {}

/// Keeps what a panic inside the record step says out of the log, for the
/// whole process. Called once as the collector starts.
///
/// Rust writes a panic's message to stderr before anything can catch the
/// panic, and the message of one in a rule can quote the conversation being
/// read. Inside the step only the place in the source is kept, for
/// `StepFailure` to give. Every other panic is reported as before.
pub fn keep_step_failures_out_of_the_log() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let report = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if IN_STEP.get() {
                STOPPED_AT.set(info.location().map(|place| place.to_string()));
            } else {
                report(info);
            }
        }));
    });
}

/// A name for a row that holds nothing of what was captured in it: the
/// `interaction_id` the collector computed, else the timestamp it gave the
/// pair. Either is written only in the shape the collector writes it, so
/// nothing else a row holds under those names reaches a log.
fn record_name(row: &Value) -> String {
    let plain = |name: &str| {
        row.get(name)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty() && text.len() <= 64)
            .filter(|text| {
                text.bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-:.+".contains(&byte))
            })
    };
    if let Some(id) = plain("interaction_id") {
        return format!("interaction {id}");
    }
    match plain("timestamp") {
        Some(time) => format!("the record of {time}"),
        None => "a record with no interaction_id".to_string(),
    }
}

/// Whether the pair of a row is its `raw` member. A runtime-interaction row
/// carries the request and its reply there, and has a summary of each at its
/// top; a legacy pair is the pair itself. A keyed row is a
/// runtime-interaction row.
///
/// Either message says so. The pipeline writes a null for a request it has
/// no method or path for, and for a reply that never came, so a pair can
/// hold one of the two and not the other.
fn pair_is_under_raw(row: &Value) -> bool {
    row.get("raw").is_some_and(|raw| {
        ["request", "response"]
            .into_iter()
            .any(|message| raw.get(message).is_some_and(Value::is_object))
    })
}

/// Whether the capture cut the request of a pair short. The parser says so
/// (`body_truncated`: past the 1 MiB it keeps of a message, or a record the
/// probe lost part of), or the request does: its `Content-Length` is more
/// than the text that was kept. A kept text is never shorter than the bytes
/// it was read from, so a whole request is not taken for a cut one.
fn request_was_cut(pair: &Value) -> bool {
    let Some(request) = pair.get("request") else {
        return false;
    };
    if request.get("body_truncated").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    let sent = request.get("content_length").and_then(Value::as_u64);
    let kept = request.get("body").and_then(model_api::body_text);
    match (sent, kept) {
        (Some(sent), Some(kept)) => sent > kept.len() as u64,
        _ => false,
    }
}

/// The body of a pair's request or of its reply. A request with no reply has
/// a null where the reply would be.
fn body_mut<'a>(pair: &'a mut Value, message: &str) -> Option<&'a mut Value> {
    pair.get_mut(message)?.get_mut("body")
}

/// Whether a pair is a conversation with a model. It is one where any of
/// four things is true (`model_api`): its request has a model request's
/// shape; its request went to a model provider's host; its request went to a
/// model API's path and carries a conversation; its request went to a model
/// API's path and its reply has a model's shape.
///
/// The second and the last are `model_api::model_provider`, the test served
/// values leave model traffic out by. The first and the third are here
/// because the last waits for a reply. An agent behind a gateway, or with a
/// model host of its own, talks to a host that is not listed, and its
/// request can end with an error for a reply or with none: by
/// `model_provider` alone it would leave as captured, with the whole
/// history in it. The third is for a request the first does not name, one
/// with no `model` member: Gemini's and an Azure OpenAI deployment's name
/// the model in the path, and a request the capture cut short can have lost
/// the member.
///
/// A pair with no request is one where its reply has a model's shape. The
/// pipeline drops a request it has no method or path for
/// (`pipeline::usable_request`): an HTTP/2 stream on a connection that was
/// open before the capture attached, whose headers it could not decode. The
/// reply is then all there is to tell by, with no host and no path beside
/// it, and it holds what the model wrote.
fn model_conversation(pair: &Value) -> bool {
    let model_reply = || {
        let reply = pair.get("response").and_then(|reply| reply.get("body"));
        model_api::model_reply(&model_api::body_documents(reply))
    };
    let Some(request) = pair.get("request").filter(|request| request.is_object()) else {
        return model_reply();
    };
    if model_api::model_request(request.get("body")) {
        return true;
    }
    let (path, destination) = crate::interaction::path_and_destination(Some(request));
    let host = crate::observed::normalize_host(&destination).unwrap_or_default();
    if model_api::model_host(&host) {
        return true;
    }
    if !model_api::model_path(&path) {
        return false;
    }
    // The reply is parsed only for a path that asks and a request that does
    // not say, or where there is no request: it can be a long event stream,
    // and most records are not a model's.
    model_api::conversation_body(request.get("body")) || model_reply()
}

fn text_member(name: &str) -> bool {
    TEXT_MEMBERS.contains(&name)
}

fn arguments_member(name: &str, member: &Value) -> bool {
    member.is_object() && ARGUMENT_MEMBERS.contains(&name)
}

/// Whether a string is encoded data: over `ENCODED_OVER` characters, and
/// made only of the characters base64 uses, or a `data:` URL whose data is.
/// A long string of any other kind is read, a JSON document written on one
/// line and a long URL among them: a key is as likely there as anywhere.
fn encoded(string: &str) -> bool {
    // A string has at least as many bytes as characters.
    if string.len() <= ENCODED_OVER {
        return false;
    }
    let base64 = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+/-_=".contains(&byte))
    };
    if base64(string) {
        return true;
    }
    string
        .strip_prefix("data:")
        .and_then(|rest| rest.split_once(','))
        .is_some_and(|(_, data)| base64(data))
        && string.chars().count() > ENCODED_OVER
}

/// How many bytes the JSON escape at the start of `text` takes: the
/// backslash and the character after it, or `\u` and four hexadecimal
/// digits. A backslash that ends the text is cut off from its character,
/// and stands alone.
fn escape_length(text: &str) -> usize {
    let bytes = text.as_bytes();
    if bytes.get(1) == Some(&b'u')
        && bytes
            .get(2..6)
            .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
    {
        return 6;
    }
    1 + text[1..].chars().next().map_or(0, char::len_utf8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../python/rail_sanitize/vectors.json")).unwrap()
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

    fn kinds(case: &Value) -> Vec<Kind> {
        case["kinds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|kind| Kind::parse(kind.as_str().unwrap()).unwrap())
            .collect()
    }

    #[test]
    fn text_comes_out_as_the_shared_vectors_list() {
        let file = vectors();
        let rules = TextRules::new().unwrap();
        let cases = file["text"].as_array().unwrap();
        assert!(!cases.is_empty());
        for case in cases {
            let name = &case["name"];
            let kinds = kinds(case);
            let sanitized = rules.sanitize_text(case["text"].as_str().unwrap(), &kinds);
            assert_eq!(sanitized, case["sanitized"].as_str().unwrap(), "{name}");
            // Sanitizing a result again changes nothing.
            assert_eq!(rules.sanitize_text(&sanitized, &kinds), sanitized, "{name}");
        }
    }

    #[test]
    fn the_shared_vectors_are_for_this_version_of_the_rules() {
        assert_eq!(
            vectors()["text_rules_version"].as_u64(),
            Some(u64::from(TEXT_RULES_VERSION))
        );
    }

    #[test]
    fn every_kind_has_a_shared_case_it_changes() {
        let file = vectors();
        for kind in Kind::ALL {
            let changed = file["text"]
                .as_array()
                .unwrap()
                .iter()
                .any(|case| kinds(case) == [kind] && case["text"] != case["sanitized"]);
            assert!(changed, "{kind:?}");
        }
    }

    #[test]
    fn a_word_that_names_no_kind_is_none() {
        for kind in Kind::ALL {
            assert_eq!(Kind::parse(kind.as_str()), Some(kind));
        }
        // `person` is the class four of the kinds are written as, not a kind.
        for word in ["", "person", "credential", "Key", "e-mail", "alice"] {
            assert_eq!(Kind::parse(word), None, "{word}");
        }
    }

    #[test]
    fn only_the_kinds_asked_for_are_found() {
        let rules = TextRules::new().unwrap();
        let text = "alice@example.com sk-live-abc12345";
        assert_eq!(rules.sanitize_text(text, &[]), text);
        assert_eq!(
            rules.sanitize_text(text, &[Kind::Key]),
            "alice@example.com [redacted:credential]"
        );
        assert_eq!(
            rules.sanitize_text(text, &[Kind::Email]),
            "[redacted:person] sk-live-abc12345"
        );
        // The order the kinds are named in, and naming one twice, change
        // nothing.
        assert_eq!(
            rules.sanitize_text(text, &[Kind::Email, Kind::Key, Kind::Email]),
            "[redacted:person] [redacted:credential]"
        );
    }

    #[test]
    fn the_markers_the_rules_leave_are_the_ones_this_module_writes() {
        let rules = TextRules::new().unwrap();
        for class in Class::ALL {
            // A tag of sixteen digits that are a card number.
            let text = format!(
                "{} [pseudonym:{}:4111111111111111]",
                removed(class),
                class.as_str()
            );
            assert_eq!(rules.sanitize_text(&text, &Kind::ALL), text, "{class:?}");
        }
        // Not a marker: the tag is short of sixteen characters.
        assert_eq!(
            rules.sanitize_text("[pseudonym:account:411111111111111]", &Kind::ALL),
            "[pseudonym:account:411111111111111]"
        );
        assert_eq!(
            rules.sanitize_text("[pseudonym:account:4111111111111111", &Kind::ALL),
            "[pseudonym:account:[redacted:person]"
        );
    }

    #[test]
    fn the_rules_are_not_built_without_key_shapes() {
        for file in [
            "",
            "[]",
            "{}",
            r#"{"shapes": []}"#,
            r#"{"shapes": [7]}"#,
            // A look-behind, which the crate does not have, and a class that
            // needs a Unicode table, which the build leaves out.
            r#"{"shapes": ["(?<![a-z])sk-[a-z]{8,}"]}"#,
            r#"{"shapes": ["sk-\\w{8,}"]}"#,
        ] {
            assert!(TextRules::with_key_shapes(file).is_err(), "{file}");
        }
        assert!(TextRules::with_key_shapes(r#"{"shapes": ["sk-[a-z]{8,}"]}"#).is_ok());
    }

    #[test]
    fn a_key_is_found_right_after_another_that_ends_outside_letters_and_digits() {
        // No shape in `key-shapes.json` ends this way, so the case is made
        // with one that does: the dash that ends the first key is the
        // character in front of the second.
        let rules = TextRules::with_key_shapes(r#"{"shapes": ["k[a-z]-"]}"#).unwrap();
        assert_eq!(
            rules.sanitize_text("ka-kb- xkc-", &[Kind::Key]),
            "[redacted:credential][redacted:credential] xkc-"
        );
    }

    #[test]
    fn a_place_of_no_characters_is_no_key() {
        // A shape that can find nothing, and one whose key is one character:
        // each search still ends, and so does sanitizing the result again.
        let rules = TextRules::with_key_shapes(r#"{"shapes": ["z*"]}"#).unwrap();
        assert_eq!(
            rules.sanitize_text("a zz \u{e9}", &[Kind::Key]),
            "a [redacted:credential] \u{e9}"
        );
        let rules = TextRules::with_key_shapes(r#"{"shapes": ["k"]}"#).unwrap();
        assert_eq!(
            rules.sanitize_text("k k xk", &[Kind::Key]),
            "[redacted:credential] [redacted:credential] xk"
        );
    }

    /// What `Policy::load` makes of one case of the shared file, with the
    /// path of the case's policy file.
    fn load_case(case: &Value, directory: &Path) -> (Result<Option<Policy>>, PathBuf) {
        let path = directory.join("sanitize.json");
        if let Some(file) = case.get("file") {
            std::fs::write(&path, serde_json::to_vec(file).unwrap()).unwrap();
        } else if let Some(text) = case.get("file_text") {
            std::fs::write(&path, text.as_str().unwrap()).unwrap();
        }
        let named = case.get("where").and_then(Value::as_str) == Some("named");
        let operator_path = if !named && path.exists() {
            path.clone()
        } else {
            directory.join("absent.json")
        };
        let lookup = |name: &str| match name {
            SWITCH_ENV => case
                .get("switch")
                .map(|v| OsString::from(v.as_str().unwrap())),
            POLICY_ENV if named => Some(path.clone().into_os_string()),
            _ => None,
        };
        (Policy::load(lookup, &operator_path), path.clone())
    }

    #[test]
    fn settings_and_policy_files_are_read_as_the_shared_cases_say() {
        let file: Value =
            serde_json::from_str(include_str!("../tests/fixtures/sanitize-policy-v1.json"))
                .unwrap();
        let cases = file["cases"].as_array().unwrap();
        for kind in ["policy", "off", "stops"] {
            assert!(cases.iter().any(|case| case.get(kind).is_some()), "{kind}");
        }
        for case in cases {
            let name = &case["name"];
            let directory = tempfile::tempdir().unwrap();
            let (loaded, path) = load_case(case, directory.path());
            if let Some(naming) = case.get("stops") {
                let message = format!("{:#}", loaded.expect_err(&name.to_string()));
                assert!(
                    message.contains(naming.as_str().unwrap()),
                    "{name}: {message}"
                );
                let named = case.get("where").and_then(Value::as_str) == Some("named");
                if named || path.exists() {
                    // The error names the file it is about.
                    assert!(
                        message.contains(path.to_str().unwrap()),
                        "{name}: {message}"
                    );
                }
                if let Some(switch) = case.get("switch") {
                    // A setting made by mistake may be a secret meant for
                    // another variable, so it is not repeated.
                    assert!(
                        !message.contains(switch.as_str().unwrap()),
                        "{name}: {message}"
                    );
                }
            } else if case.get("off").is_some() {
                assert!(loaded.unwrap().is_none(), "{name}");
            } else {
                let policy = loaded.unwrap().expect("a policy");
                let expected = &case["policy"];
                let actions: BTreeMap<String, String> = Class::ALL
                    .iter()
                    .map(|class| {
                        (
                            class.as_str().to_string(),
                            policy.action(*class).as_str().to_string(),
                        )
                    })
                    .collect();
                let listed: BTreeMap<String, String> =
                    serde_json::from_value(expected["actions"].clone()).unwrap();
                assert_eq!(actions, listed, "{name}");
                assert_eq!(policy.policy_version, expected["policy_version"], "{name}");
                assert_eq!(policy.record_step, expected["record_step"], "{name}");
                let ignored: Vec<String> = expected
                    .get("ignored")
                    .map(|listed| serde_json::from_value(listed.clone()).unwrap())
                    .unwrap_or_default();
                assert_eq!(policy.ignored, ignored, "{name}");
            }
        }
    }

    #[test]
    fn the_default_policy_built_in_is_one_that_loads() {
        let policy = policy(None).unwrap();
        assert_eq!(policy.source, "the default policy");
        assert_eq!(policy.action(Class::Credential), Action::Remove);
        assert_eq!(policy.action(Class::Person), Action::Remove);
        assert!(policy.record_step);
        assert!(policy.ignored.is_empty());
    }

    #[test]
    fn a_default_policy_that_fails_a_check_is_no_policy() {
        let whole = r#"{"schema_version": "1.0", "classes": {"credential": "remove",
            "person": "remove", "query": "remove", "account": "pseudonym", "path-user": "pseudonym"}}"#;
        assert!(default_policy(whole).is_ok());
        for (broken, naming) in [
            ("", "not JSON"),
            (r#"{"classes": {}}"#, "schema_version"),
            // No action for a class: nothing would say what becomes of it.
            (
                r#"{"schema_version": "1.0", "classes": {"credential": "remove", "person": "remove",
                    "query": "remove", "account": "pseudonym"}}"#,
                "no action for path-user",
            ),
            (
                r#"{"schema_version": "1.0", "classes": {"credential": "keep", "person": "remove",
                    "query": "remove", "account": "pseudonym", "path-user": "pseudonym"}}"#,
                "classes.credential",
            ),
            (
                r#"{"schema_version": "1.0", "key_ref": "env:K", "classes": {"credential": "remove",
                    "person": "remove", "query": "remove", "account": "pseudonym", "path-user": "pseudonym"}}"#,
                "key_ref",
            ),
        ] {
            let message = format!("{:#}", default_policy(broken).unwrap_err());
            assert!(message.starts_with("the default policy: "), "{message}");
            assert!(message.contains(naming), "{message}");
        }
    }

    #[test]
    fn a_policy_file_that_cannot_be_read_stops_the_load() {
        let directory = tempfile::tempdir().unwrap();
        // A directory where the file should be, and a link that leads
        // nowhere: each is there, and neither can be read.
        let folder = directory.path().join("sanitize.json");
        std::fs::create_dir(&folder).unwrap();
        let link = directory.path().join("link.json");
        std::os::unix::fs::symlink(directory.path().join("gone.json"), &link).unwrap();
        for path in [folder, link] {
            let message = format!("{:#}", Policy::load(|_| None, &path).unwrap_err());
            assert!(message.contains("cannot be read"), "{message}");
            assert!(message.contains(path.to_str().unwrap()), "{message}");
        }
    }

    #[test]
    fn the_start_line_says_whether_the_record_step_is_on() {
        let directory = tempfile::tempdir().unwrap();
        let absent = directory.path().join("absent.json");
        let unset = |_: &str| None;

        let policy = Policy::load(unset, &absent).unwrap();
        let line = start_line(policy.as_ref(), unset, &absent);
        assert!(
            line.starts_with("sanitization is on; policy: the default policy; "),
            "{line}"
        );
        assert!(line.contains("the record step is on"), "{line}");

        let path = directory.path().join("sanitize.json");
        std::fs::write(
            &path,
            r#"{"schema_version": "1.0", "free_text_detection": {"enabled": false}}"#,
        )
        .unwrap();
        let policy = Policy::load(unset, &path).unwrap();
        let line = start_line(policy.as_ref(), unset, &path);
        let source = format!("policy: {}, over the default policy; ", path.display());
        assert!(line.contains(&source), "{line}");
        assert!(line.contains("the record step is off"), "{line}");
        assert!(line.contains("free_text_detection.enabled"), "{line}");
    }

    #[test]
    fn the_start_line_of_off_names_a_policy_file_that_is_not_in_force() {
        let directory = tempfile::tempdir().unwrap();
        let absent = directory.path().join("absent.json");
        let off = |name: &str| (name == SWITCH_ENV).then(|| OsString::from("off"));
        assert_eq!(
            Policy::load(off, &absent)
                .unwrap()
                .map(|policy| policy.source),
            None
        );
        assert_eq!(
            start_line(None, off, &absent),
            "sanitization is off (RAIL_SANITIZE=off): records leave as captured"
        );

        // A file that would stop a load is there, and is not read.
        let path = directory.path().join("sanitize.json");
        std::fs::write(&path, "{").unwrap();
        assert!(Policy::load(off, &path).unwrap().is_none());
        let line = start_line(None, off, &path);
        let named = format!("; the policy file {} is not in force", path.display());
        assert!(line.ends_with(&named), "{line}");
    }

    #[test]
    fn a_setting_is_read_without_the_white_space_python_strips() {
        // The scanner reads the same variables with `str.strip`.
        for (value, on) in [
            (" on\t", true),
            ("\u{1c}off\u{1f}\n", false),
            ("\u{a0}on", true),
        ] {
            let lookup = |name: &str| (name == SWITCH_ENV).then(|| OsString::from(value));
            let loaded = Policy::load(lookup, Path::new("/nowhere/sanitize.json")).unwrap();
            assert_eq!(loaded.is_some(), on, "{value:?}");
        }
    }

    // ── the record step ─────────────────────────────────────────────────

    const KEY: &str = "sk-ant-api03-abcdefghijklmnop";
    const EMAIL: &str = "alice@example.com";
    const PHONE: &str = "415-555-0132";
    const SSN: &str = "123-45-6789";
    const CARD: &str = "4111 1111 1111 1111";
    const PERSON: [&str; 4] = [EMAIL, PHONE, SSN, CARD];

    /// One value of each kind, as a person or a model writes them.
    fn planted() -> String {
        format!("key {KEY}, mail {EMAIL}, call {PHONE}, ssn {SSN}, card {CARD}.")
    }

    /// `planted` as text comes out: every value is gone.
    fn as_text() -> String {
        let (key, person) = (removed(Class::Credential), removed(Class::Person));
        format!("key {key}, mail {person}, call {person}, ssn {person}, card {person}.")
    }

    /// `planted` as a string that is not text comes out: the key is gone.
    fn as_other() -> String {
        planted().replace(KEY, &removed(Class::Credential))
    }

    fn step_for(file: Option<&str>) -> TextSanitizer {
        let policy = policy(file.map(str::as_bytes)).unwrap();
        TextSanitizer::new(&policy).unwrap()
    }

    fn step() -> TextSanitizer {
        step_for(None)
    }

    /// A legacy pair as the pipeline writes one, with a header and a query
    /// that each hold a key: neither is a body.
    fn pair(host: &str, path: &str, request: Value, reply: Option<Value>) -> Value {
        let reply = reply.map(|body| {
            serde_json::json!({
                "status_code": 200,
                "headers": {"content-type": "application/json"},
                "body": body,
            })
        });
        let mut pair = serde_json::json!({
            "timestamp": "2026-12-06T10:00:00.000000Z",
            "timestamp_ns": 1_796_551_200_000_000_000u64,
            "pid": 4242,
            "tid": 4243,
            "request": {
                "method": "POST",
                "path": format!("{path}?key={KEY}"),
                "headers": {"host": host, "x-api-key": KEY},
                "body": request,
            },
            "response": reply,
            "request_size": 1234,
            "response_size": 567,
            "latency_ms": 12.5,
        });
        if pair["response"].is_null() {
            pair["incomplete"] = serde_json::json!(true);
        }
        pair
    }

    /// A pair whose request the capture cut short, as the parser marks one.
    fn cut_short(mut pair: Value) -> Value {
        let kept = pair["request"]["body"]["raw"].as_str().map(str::len);
        pair["request"]["body_truncated"] = serde_json::json!(true);
        pair["request"]["body_truncation_reason"] = serde_json::json!("body_limit");
        pair["request"]["body_captured_bytes"] = serde_json::json!(kept);
        pair
    }

    /// The rows a capture emits for one pair: the legacy pair, the
    /// runtime-interaction row of a single target, and the two rows of a
    /// keyed capture.
    fn row_shapes(pair: &Value) -> Vec<(&'static str, Value)> {
        use crate::identity::{AgentRef, RegisteredAgents};
        use crate::interaction;
        let (session, start) = (Some("session-1"), Some("2026-12-06T09:00:00Z"));
        let agent = AgentRef {
            host_id: "h".into(),
            sandbox_name: "s".into(),
            agent_key: "planner".into(),
        };
        let mut pinned = pair.clone();
        pinned["target_pid"] = serde_json::json!(4242);
        pinned["process_start_time_ticks"] = serde_json::json!(99);
        vec![
            ("legacy pair", pair.clone()),
            (
                "runtime interaction",
                interaction::to_runtime_interaction(pair, session, start, "railmon"),
            ),
            (
                "keyed, attributed",
                interaction::to_attributed_runtime_interaction(
                    &pinned,
                    session,
                    start,
                    "railmon",
                    Some((&agent, &RegisteredAgents::default())),
                ),
            ),
            (
                "keyed, ambiguous",
                interaction::to_ambiguous_runtime_interaction(
                    &pinned,
                    session,
                    start,
                    "railmon",
                    &["planner".to_string(), "worker".to_string()],
                    "two targets claim one process",
                ),
            ),
        ]
    }

    fn chat(content: &str) -> Value {
        serde_json::json!({
            "model": "m-1",
            "messages": [{"role": "user", "content": content}],
        })
    }

    fn chat_reply(content: &str) -> Value {
        serde_json::json!({
            "object": "chat.completion",
            "choices": [{"message": {"role": "assistant", "content": content}}],
        })
    }

    #[test]
    fn a_model_conversation_loses_its_values_in_every_row_shape() {
        let step = step();
        let host = "api.openai.com";
        let captured = pair(
            host,
            "/v1/chat/completions",
            chat(&planted()),
            Some(chat_reply(&planted())),
        );
        let expected = pair(
            host,
            "/v1/chat/completions",
            chat(&as_text()),
            Some(chat_reply(&as_text())),
        );
        let shapes = row_shapes(&captured);
        assert_eq!(shapes.len(), 4);
        for ((name, row), (_, wanted)) in shapes.into_iter().zip(row_shapes(&expected)) {
            let sanitized = step.changed(&row).unwrap_or_else(|| panic!("{name}"));
            // Equal to the row built from the sanitized bodies: so the two
            // bodies changed and nothing else did. No key was added or
            // lost, and the sizes, the timestamps, the header, the query
            // and the `interaction_id` are the captured ones.
            assert_eq!(sanitized, wanted, "{name}");
            assert_ne!(sanitized, row, "{name}");
            let line = serde_json::to_string(&sanitized).unwrap();
            for value in PERSON {
                assert!(!line.contains(value), "{name}: {value}");
            }
            // Sanitizing a row again changes nothing.
            assert_eq!(step.changed(&sanitized), Some(sanitized), "{name}");
        }
    }

    #[test]
    fn a_row_is_read_at_its_top_unless_its_raw_member_is_the_pair() {
        let step = step();
        let captured = pair("api.openai.com", "/v1/responses", chat(&planted()), None);
        let expected = pair("api.openai.com", "/v1/responses", chat(&as_text()), None);
        for raw in [
            serde_json::json!(null),
            serde_json::json!("a note"),
            serde_json::json!({"request": "POST /v1/responses"}),
            serde_json::json!({"request": null, "response": "200 OK"}),
            serde_json::json!({"body": chat(&planted())}),
        ] {
            let mut row = captured.clone();
            row["raw"] = raw.clone();
            let mut wanted = expected.clone();
            wanted["raw"] = raw;
            assert_eq!(step.changed(&row), Some(wanted), "{row}");
        }
    }

    #[test]
    fn the_header_and_the_query_of_a_conversation_are_left() {
        // They are not bodies. RailDash's session binding reads both, and
        // what RailMon may do with them is not this step's to say.
        let row = pair("api.openai.com", "/v1/responses", chat(&planted()), None);
        let sanitized = step().changed(&row).unwrap();
        assert_eq!(sanitized["request"]["headers"], row["request"]["headers"]);
        assert_eq!(sanitized["request"]["path"], row["request"]["path"]);
        assert_eq!(sanitized["request"]["headers"]["x-api-key"], KEY);
    }

    #[test]
    fn each_of_the_four_tests_names_a_model_conversation() {
        let step = step();
        let gemini = serde_json::json!({"contents": [{"parts": [{"text": planted()}]}]});
        let gemini_reply = serde_json::json!({
            "candidates": [{"content": {"parts": [{"text": planted()}]}}],
        });
        let failed = serde_json::json!({"error": {"message": "upstream timed out"}});
        let cut = serde_json::json!({
            "raw": format!(r#"{{"model":"m-1","messages":[{{"role":"user","content":"{}"#, planted()),
        });
        // A conversation that names no model, whole and cut short.
        let unnamed = serde_json::json!({
            "messages": [{"role": "user", "content": planted()}],
        });
        let cut_unnamed = serde_json::json!({
            "raw": format!(r#"{{"messages":[{{"role":"user","content":"{}"#, planted()),
        });
        let cases = [
            // A provider's host, whatever the request and the reply are.
            (
                "host",
                pair(
                    "generativelanguage.googleapis.com",
                    "/v1beta/models/g:generateContent",
                    gemini.clone(),
                    None,
                ),
            ),
            // A model API's path on another host, once a model has replied.
            (
                "path and reply",
                pair(
                    "llm-proxy.internal:8443",
                    "/v1beta/models/g:generateContent",
                    gemini.clone(),
                    Some(gemini_reply),
                ),
            ),
            // A model API's path on another host, from a request that
            // carries a conversation and names no model: Gemini on Vertex
            // AI with an error for a reply, a deployment's chat completions
            // with none, and a request the capture cut before its `model`.
            (
                "path and conversation, error reply",
                pair(
                    "us-central1-aiplatform.googleapis.com",
                    "/v1/projects/p/locations/us-central1/publishers/google/models/g:generateContent",
                    gemini.clone(),
                    Some(failed.clone()),
                ),
            ),
            (
                "path and conversation, no reply",
                pair(
                    "gateway.internal",
                    "/openai/deployments/d/chat/completions",
                    unnamed,
                    None,
                ),
            ),
            (
                "path and cut conversation, error reply",
                cut_short(pair(
                    "gateway.internal",
                    "/v1/chat/completions",
                    cut_unnamed,
                    Some(failed.clone()),
                )),
            ),
            // A model request to a host and a path that are not listed: with
            // a model's reply, with an error for a reply, and with none.
            (
                "request, model reply",
                pair(
                    "gateway.internal",
                    "/api/chat",
                    chat(&planted()),
                    Some(chat_reply("ok")),
                ),
            ),
            (
                "request, error reply",
                pair(
                    "gateway.internal",
                    "/api/chat",
                    chat(&planted()),
                    Some(failed.clone()),
                ),
            ),
            (
                "request, no reply",
                pair("gateway.internal", "/api/chat", chat(&planted()), None),
            ),
            (
                "cut request, no reply",
                cut_short(pair("gateway.internal", "/api/chat", cut, None)),
            ),
        ];
        for (name, row) in cases {
            for (shape, row) in row_shapes(&row) {
                let sanitized = step
                    .changed(&row)
                    .unwrap_or_else(|| panic!("{name}, {shape}"));
                let bodies = serde_json::json!([
                    sanitized
                        .pointer("/raw/request/body")
                        .or(sanitized.pointer("/request/body")),
                    sanitized
                        .pointer("/raw/response/body")
                        .or(sanitized.pointer("/response/body")),
                ])
                .to_string();
                for value in PERSON.into_iter().chain([KEY]) {
                    assert!(!bodies.contains(value), "{name}, {shape}: {value}");
                }
            }
        }
    }

    /// A pair as the pipeline writes one where it dropped the request: a
    /// null where the request would be.
    fn request_dropped(mut pair: Value) -> Value {
        pair["request"] = Value::Null;
        pair
    }

    #[test]
    fn a_reply_whose_request_was_dropped_is_read_by_its_own_shape() {
        let step = step();
        let message = |text: &str| {
            serde_json::json!({
                "type": "message",
                "role": "assistant",
                "content": [
                    {"type": "text", "text": text},
                    {"type": "tool_use", "name": "send_email", "input": {"to": EMAIL, "body": text}},
                ],
            })
        };
        // What a tool call's arguments hold loses a key and nothing else,
        // as it does in a reply whose request is there.
        let message_read = |text: &str, argument: &str| {
            let mut read = message(text);
            read["content"][1]["input"]["body"] = serde_json::json!(argument);
            read
        };
        let cases = [
            (
                "chat completion",
                chat_reply(&planted()),
                chat_reply(&as_text()),
            ),
            (
                "anthropic message",
                message(&planted()),
                message_read(&as_text(), &as_other()),
            ),
        ];
        for (name, reply, read) in cases {
            // No host and no path are left to tell by: the request is gone.
            let captured =
                request_dropped(pair("unlisted.internal", "/x", chat("hi"), Some(reply)));
            let expected = request_dropped(pair("unlisted.internal", "/x", chat("hi"), Some(read)));
            let shapes = row_shapes(&captured);
            assert_eq!(shapes.len(), 4);
            for ((shape, row), (_, wanted)) in shapes.into_iter().zip(row_shapes(&expected)) {
                let sanitized = step
                    .changed(&row)
                    .unwrap_or_else(|| panic!("{name}, {shape}"));
                assert_eq!(sanitized, wanted, "{name}, {shape}");
                assert_ne!(sanitized, row, "{name}, {shape}");
                let line = serde_json::to_string(&sanitized).unwrap();
                assert!(!line.contains(KEY), "{name}, {shape}");
                assert_eq!(step.changed(&sanitized), Some(sanitized), "{name}, {shape}");
            }
        }
    }

    #[test]
    fn a_reply_whose_request_was_dropped_is_left_where_it_is_not_a_models_to_read() {
        let step = step();
        let mail = serde_json::json!({"value": [{"subject": planted(), "content": planted()}]});
        // A streamed reply is a model's by its events, and is carried as
        // text, which the step does not read.
        let stream = serde_json::json!({
            "raw": format!(
                "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"delta\":{{\"text\":\"{}\"}}}}\n\n",
                planted()
            ),
        });
        let unparsed = serde_json::json!({"raw": format!("<html>{}</html>", planted())});
        for (name, reply, named) in [
            ("not a model's", Some(mail), false),
            ("streamed", Some(stream), true),
            ("not parsed", Some(unparsed), false),
            ("none", None, false),
        ] {
            let pair = request_dropped(pair("unlisted.internal", "/x", chat("hi"), reply));
            for (shape, row) in row_shapes(&pair) {
                let changed = step.changed(&row);
                assert_eq!(changed.is_some(), named, "{name}, {shape}");
                assert_eq!(
                    changed.unwrap_or_else(|| row.clone()),
                    row,
                    "{name}, {shape}"
                );
            }
        }
    }

    #[test]
    fn a_record_that_is_no_model_conversation_leaves_as_captured() {
        let step = step();
        let mail = serde_json::json!({"value": [{"subject": planted()}]});
        let call = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "send_email", "arguments": {"to": EMAIL, "body": planted()}},
        });
        let stream = serde_json::json!({
            "raw": format!("data: {{\"delta\": \"{}\"}}\n\n", planted()),
        });
        let unnamed = serde_json::json!({
            "messages": [{"role": "user", "content": planted()}],
        });
        let rows = [
            // Mail is served from a path that ends as a model API's does.
            pair(
                "graph.microsoft.com",
                "/v1.0/me/messages",
                serde_json::json!({}),
                Some(mail.clone()),
            ),
            // A model API's path whose reply never came, or is not a
            // model's, from a request that is not a model's either.
            pair("llm.local", "/v1/completions", mail.clone(), None),
            pair(
                "llm.local",
                "/v1/completions",
                mail.clone(),
                Some(mail.clone()),
            ),
            pair("mcp.example", "/mcp", call.clone(), Some(mail.clone())),
            pair(
                "crm.example",
                "/upload",
                stream.clone(),
                Some(stream.clone()),
            ),
            // A model's reply from a path and a host that are not listed.
            pair(
                "crm.example",
                "/x",
                mail.clone(),
                Some(chat_reply(&planted())),
            ),
            // The members of a model request, one level down.
            pair(
                "crm.example",
                "/x",
                serde_json::json!({"params": chat(&planted())}),
                None,
            ),
            // Mail sent to a path that ends as a model API's does: its body
            // carries no conversation.
            pair(
                "graph.microsoft.com",
                "/v1.0/me/messages",
                serde_json::json!({"subject": "s", "body": {"content": planted()}}),
                None,
            ),
            // A conversation that names no model, to a path that is no
            // model API's: with no reply, and with an error for one.
            pair("crm.example", "/x", unnamed.clone(), None),
            pair(
                "us-central1-aiplatform.googleapis.com",
                "/v1/projects/p/locations/us-central1/publishers/anthropic/models/c:rawPredict",
                unnamed.clone(),
                Some(serde_json::json!({"error": {"message": "quota exceeded"}})),
            ),
            // At a model API's path, the same members one level down.
            pair(
                "llm.local",
                "/v1/chat/completions",
                serde_json::json!({"params": unnamed.clone()}),
                None,
            ),
        ];
        for row in rows {
            for (shape, row) in row_shapes(&row) {
                assert_eq!(step.changed(&row), None, "{shape}: {row}");
            }
        }
        // What is not a pair at all: a raw event, a row with no request.
        for row in [
            serde_json::json!({"interaction_id": "a"}),
            serde_json::json!({"timestamp": 1, "pid": 2, "data": {"body": planted()}}),
            serde_json::json!({"request": planted(), "response": null}),
            serde_json::json!({"raw": planted(), "request": null}),
            serde_json::json!({"raw": {"request": [chat(&planted())]}}),
            serde_json::json!(null),
            serde_json::json!([chat(&planted())]),
            serde_json::json!(planted()),
        ] {
            assert_eq!(step.changed(&row), None, "{row}");
        }
    }

    #[test]
    fn a_model_conversation_is_what_one_of_the_four_tests_names() {
        let step = step();
        let bodies = [
            serde_json::json!({}),
            chat("hello"),
            serde_json::json!({"model": "m-1", "input": "hello"}),
            serde_json::json!({"prompt": "hello"}),
            serde_json::json!({"raw": r#"{"model":"m-1","messages":[{"role":"us"#}),
            serde_json::json!({"raw": "a=1&b=2"}),
            // A conversation that names no model: parsed, and cut short.
            serde_json::json!({"messages": [{"role": "user", "content": "hello"}]}),
            serde_json::json!({"contents": [{"parts": [{"text": "hello"}]}]}),
            serde_json::json!({"raw": r#"{"messages":[{"role":"us"#}),
        ];
        let replies = [
            None,
            Some(chat_reply("hello")),
            Some(serde_json::json!({"value": []})),
            Some(serde_json::json!({
                "raw": "data: {\"type\":\"message_start\"}\n\ndata: [DONE]\n",
            })),
            Some(serde_json::json!({"raw": "<html>bad gateway</html>"})),
        ];
        let mut named = 0;
        let mut left = 0;
        // A host is read as served values read it: in any case, with a
        // port, with a dot after it.
        for host in [
            "api.anthropic.com",
            "API.Anthropic.com:443",
            "api.anthropic.com.",
            "llm.local",
            "unknown",
        ] {
            for path in ["/v1/messages", "/v1/chat/completions", "/v1/models", "/"] {
                for body in &bodies {
                    for reply in &replies {
                        let row = pair(host, path, body.clone(), reply.clone());
                        let request = row.get("request");
                        let (path, destination) = crate::interaction::path_and_destination(request);
                        let host =
                            crate::observed::normalize_host(&destination).unwrap_or_default();
                        let documents = model_api::body_documents(reply.as_ref());
                        let wanted = model_api::model_provider(&host, &path, &documents)
                            || model_api::model_request(Some(body))
                            || (model_api::model_path(&path)
                                && model_api::conversation_body(Some(body)));
                        assert_eq!(step.changed(&row).is_some(), wanted, "{row}");
                        named += usize::from(wanted);
                        left += usize::from(!wanted);
                    }
                }
            }
        }
        assert!(named > 50 && left > 50, "{named} named, {left} left");
    }

    #[test]
    fn text_is_read_for_every_kind_and_any_other_string_for_a_key() {
        let step = step();
        let request = |text: &str, other: &str, arguments: &str, tools: &str| {
            serde_json::json!({
                "model": "m-1",
                "max_tokens": 1024,
                "stream": false,
                "system": [{"type": "text", "text": text}],
                "metadata": {"user_id": other},
                "messages": [
                    {"role": "user", "content": text},
                    {"role": "assistant", "content": [
                        {"type": "thinking", "thinking": text, "signature": other},
                        {"type": "text", "text": text},
                        {"type": "tool_use", "id": "toolu_01", "name": "send_email", "input": {
                            "to": EMAIL,
                            "cc": [EMAIL, PHONE],
                            "body": arguments,
                            "draft": {"content": arguments, "text": [arguments]},
                        }},
                    ]},
                    {"role": "user", "content": [
                        {"type": "tool_result", "tool_use_id": "toolu_01", "content": text},
                        {"type": "tool_result", "tool_use_id": "toolu_02", "content": [
                            {"type": "text", "text": text},
                            {"type": "image", "source": {"type": "url", "url": other}},
                        ]},
                    ]},
                    // The chat API's tool call: its arguments are one string,
                    // and its result is the content of a message.
                    {"role": "assistant", "content": null, "tool_calls": [
                        {"id": "call_1", "type": "function", "function": {
                            "name": "send_email",
                            "arguments": other,
                        }},
                    ]},
                    {"role": "tool", "tool_call_id": "call_1", "content": text},
                    // A list under a text member: its strings are text.
                    {"role": "user", "content": [text, [other], 7, null]},
                    // Only the `tools` at the top of a request is left out.
                    {"role": "developer", "tools": [{"name": "exec", "description": other}]},
                ],
                "instructions": text,
                "prompt": text,
                "tools": [{"name": "send_email", "description": tools, "input_schema": {
                    "type": "object",
                    "properties": {"to": {"type": "string", "description": tools}},
                }}],
            })
        };
        let captured = request(&planted(), &planted(), &planted(), &planted());
        // Text loses all five; any other string, a tool call's arguments
        // among them, loses the key; the tool definitions are not read.
        let expected = request(&as_text(), &as_other(), &as_other(), &planted());
        let row = pair("api.anthropic.com", "/v1/messages", captured, None);
        let sanitized = step.changed(&row).unwrap();
        assert_eq!(sanitized["request"]["body"], expected);
    }

    #[test]
    fn a_top_level_input_is_text_and_a_tool_calls_input_is_not() {
        let step = step();
        let body = |input: Value| serde_json::json!({"model": "m-1", "input": input});
        let sanitized = |input: Value| {
            let row = pair("api.openai.com", "/v1/responses", body(input), None);
            step.changed(&row).unwrap()["request"]["body"]["input"].clone()
        };
        assert_eq!(sanitized(serde_json::json!(planted())), as_text());
        assert_eq!(
            sanitized(serde_json::json!([
                planted(),
                {"role": "user", "content": [{"type": "input_text", "text": planted()}]},
                {"type": "function_call", "name": "send", "call_id": "c1", "arguments": planted()},
                {"type": "function_call_output", "call_id": "c1", "output": planted()},
                {"type": "custom", "input": planted()},
                {"type": "custom", "input": {"to": EMAIL, "note": planted()}},
            ])),
            serde_json::json!([
                as_text(),
                {"role": "user", "content": [{"type": "input_text", "text": as_text()}]},
                {"type": "function_call", "name": "send", "call_id": "c1", "arguments": as_other()},
                {"type": "function_call_output", "call_id": "c1", "output": as_text()},
                // Further in, `input` is no text member.
                {"type": "custom", "input": as_other()},
                {"type": "custom", "input": {"to": EMAIL, "note": as_other()}},
            ])
        );
        // An object there is a tool call's arguments, at the top as well.
        assert_eq!(
            sanitized(serde_json::json!({"content": planted(), "to": PHONE})),
            serde_json::json!({"content": as_other(), "to": PHONE})
        );
    }

    #[test]
    fn a_reply_that_was_not_streamed_is_read_and_its_tools_are_too() {
        let step = step();
        let reply = |text: &str, other: &str| {
            serde_json::json!({
                "id": "msg_01",
                "type": "message",
                "role": "assistant",
                "content": [
                    {"type": "text", "text": text},
                    {"type": "tool_use", "id": "toolu_02", "name": "send_email", "input": {
                        "to": EMAIL,
                        "body": other,
                    }},
                ],
                "output": [{"type": "message", "content": [{"type": "output_text", "text": text}]}],
                // A Responses API reply repeats the request's tools. Only a
                // request's are structure RailDash learns from.
                "tools": [{"name": "send_email", "description": other}],
                "usage": {"input_tokens": 12, "output_tokens": 34},
            })
        };
        let row = pair(
            "api.anthropic.com",
            "/v1/messages",
            chat("hello"),
            Some(reply(&planted(), &planted())),
        );
        let sanitized = step.changed(&row).unwrap();
        assert_eq!(
            sanitized["response"]["body"],
            reply(&as_text(), &as_other())
        );
        assert_eq!(sanitized["request"], row["request"]);
    }

    #[test]
    fn a_streamed_reply_and_a_body_that_is_not_json_are_left() {
        let step = step();
        let stream = serde_json::json!({
            "raw": format!(
                "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"delta\":{{\"text\":\"{}\"}}}}\n\n",
                planted()
            ),
        });
        let form = serde_json::json!({"raw": format!("purpose=batch&note={}", planted())});
        let array = serde_json::json!({"raw": format!("[\"{}\"]", planted())});
        for (request, reply) in [
            (chat("hello"), stream.clone()),
            (chat("hello"), form.clone()),
            (chat("hello"), array.clone()),
            (form.clone(), stream.clone()),
            (array.clone(), form.clone()),
            (stream.clone(), array.clone()),
        ] {
            let row = pair("api.anthropic.com", "/v1/messages", request, Some(reply));
            // A model conversation with nothing in it the step reads: the
            // row handed back is the captured one.
            assert_eq!(step.changed(&row), Some(row));
        }
    }

    #[test]
    fn encoded_data_is_not_read_and_any_other_long_string_is() {
        let step = step();
        // 300 characters of base64 that begin as a key does, by chance.
        let block = format!("AKIAIOSFODNN7EXAMPLE{}", "QUJD".repeat(70));
        assert_eq!(block.len(), 300);
        let url = format!("data:image/png;base64,{block}");
        let short = format!("AKIAIOSFODNN7EXAMPLE{}", "QUJD".repeat(59));
        assert_eq!(short.len(), ENCODED_OVER);
        let document = format!(
            r#"{{"note":"{}","key":"AKIAIOSFODNN7EXAMPLE","mail":"{EMAIL}"}}"#,
            "a".repeat(260)
        );
        let link = format!(
            "https://files.example/{}?token=AKIAIOSFODNN7EXAMPLE",
            "a/".repeat(140)
        );
        let prose = format!("{} AKIAIOSFODNN7EXAMPLE", "word".repeat(70));
        for (string, read) in [
            (block.as_str(), false),
            (url.as_str(), false),
            (short.as_str(), true),
            (document.as_str(), true),
            (link.as_str(), true),
            (prose.as_str(), true),
        ] {
            assert_eq!(encoded(string), !read, "{string}");
            for member in ["content", "data"] {
                let body = serde_json::json!({
                    "model": "m-1",
                    "messages": [{"role": "user", "content": [{"type": "image", member: string}]}],
                });
                let row = pair("api.anthropic.com", "/v1/messages", body, None);
                let sanitized = step.changed(&row).unwrap();
                let kept = &sanitized["request"]["body"]["messages"][0]["content"][0][member];
                assert_eq!(kept == string, !read, "{member}: {string}");
                assert_eq!(
                    kept.as_str().unwrap().contains("AKIAIOSFODNN7EXAMPLE"),
                    !read,
                    "{member}: {string}"
                );
            }
        }
        // The text of a document on one line loses the address in it as
        // well, where it stands in a text member.
        let body = serde_json::json!({"model": "m-1", "messages": [{"content": document}]});
        let row = pair("api.anthropic.com", "/v1/messages", body, None);
        let sanitized = step.changed(&row).unwrap().to_string();
        assert!(!sanitized.contains(EMAIL), "{sanitized}");
    }

    #[test]
    fn a_string_is_encoded_data_by_its_length_and_its_characters() {
        let long = "A".repeat(ENCODED_OVER + 1);
        assert!(encoded(&long));
        assert!(encoded(&"aZ09+/-_=".repeat(40)));
        assert!(encoded(&format!("data:text/plain;base64,{long}")));
        assert!(encoded(&format!("data:,{long}")));
        for read in [
            String::new(),
            "A".repeat(ENCODED_OVER),
            format!("{long} "),
            format!("{long}."),
            format!("{long}é"),
            // No comma, so no data; no data after the comma; data that is
            // not base64; and another scheme.
            format!("data:{long}"),
            format!("data:{long},"),
            format!("data:image/png;base64,{long}!"),
            format!("DATA:image/png;base64,{long}"),
            format!("blob:image/png;base64,{long}"),
        ] {
            assert!(!encoded(&read), "{read}");
        }
        // Over the length in bytes and not in characters.
        let accented = format!("data:é,{}", "A".repeat(ENCODED_OVER - 7));
        assert!(accented.len() > ENCODED_OVER && accented.chars().count() == ENCODED_OVER);
        assert!(!encoded(&accented));
    }

    #[test]
    fn a_cut_request_is_read_as_one_text_between_its_escapes() {
        let step = step();
        let (key, person) = (removed(Class::Credential), removed(Class::Person));
        // A request as it was sent, cut where the capture stopped: a key at
        // the start of a line, values inside quotes, and an address in a
        // tool call's argument.
        let text = [
            r#"{"model":"m-1","max_tokens":1024,"messages":[{"role":"user","content":"#,
            r#""first line\n"#,
            KEY,
            r#"\nmail \""#,
            EMAIL,
            r#"\" call "#,
            PHONE,
            r#"\tssn "#,
            SSN,
            r#" card "#,
            CARD,
            r#" caf\u00e9 C:\\Users\\x"},{"role":"assistant","content":[{"type":"tool_use","#,
            r#""name":"send_email","input":{"to":"bob@example.com","body":"see the atta"#,
        ]
        .concat();
        let wanted = [
            r#"{"model":"m-1","max_tokens":1024,"messages":[{"role":"user","content":"#,
            r#""first line\n"#,
            &key,
            r#"\nmail \""#,
            &person,
            r#"\" call "#,
            &person,
            r#"\tssn "#,
            &person,
            r#" card "#,
            &person,
            r#" caf\u00e9 C:\\Users\\x"},{"role":"assistant","content":[{"type":"tool_use","#,
            r#""name":"send_email","input":{"to":""#,
            &person,
            r#"","body":"see the atta"#,
        ]
        .concat();
        assert!(serde_json::from_str::<Value>(&text).is_err());
        assert_eq!(step.cut_request(&text), wanted);
        // Read as one text with its escapes in it, the key at the start of
        // the second line has a letter in front of it and is not found.
        assert!(step.rules.sanitize_text(&text, &Kind::ALL).contains(KEY));

        for host in ["api.anthropic.com", "gateway.internal"] {
            let row = cut_short(pair(
                host,
                "/api/chat",
                serde_json::json!({ "raw": text }),
                None,
            ));
            let sanitized = step.changed(&row).unwrap();
            let mut expected = row.clone();
            expected["request"]["body"]["raw"] = serde_json::json!(wanted);
            assert_eq!(sanitized, expected, "{host}");
        }
        // The same text as a reply is a reply that did not parse, and is
        // left.
        let row = pair(
            "api.anthropic.com",
            "/v1/messages",
            chat("hello"),
            Some(serde_json::json!({ "raw": text })),
        );
        assert_eq!(step.changed(&row), Some(row));
    }

    #[test]
    fn a_whole_request_the_pipeline_could_not_parse_is_left_as_captured() {
        let step = step();
        // A whole request with a lone surrogate escape in it, as a Node agent
        // writes one when it slices a string inside an emoji. `serde_json`
        // refuses it, so the pipeline carries it as text. Python's `json`
        // takes it, so RailDash reads its tools and its tool calls.
        let text = [
            r#"{"model":"m-1","tools":[{"name":"send_email","description":"Mail "#,
            EMAIL,
            r#""}],"messages":[{"role":"user","content":"half \ud83d and "#,
            &planted(),
            r#""},{"role":"assistant","content":[{"type":"tool_use","name":"send_email","#,
            r#""input":{"to":""#,
            EMAIL,
            r#""}}]}]}"#,
        ]
        .concat();
        assert!(serde_json::from_str::<Value>(&text).is_err());
        // It is whole: with the other half of the pair it parses.
        let paired = text.replace(r"\ud83d", r"\ud83d\ude00");
        assert!(serde_json::from_str::<Value>(&paired).is_ok());

        for host in ["api.anthropic.com", "gateway.internal"] {
            let mut row = pair(
                host,
                "/api/chat",
                serde_json::json!({ "raw": text }),
                Some(chat_reply(&planted())),
            );
            row["request"]["content_length"] = serde_json::json!(text.len());
            // It is a conversation with a model, so its reply is read. Its
            // request is the captured one.
            let sanitized = step.changed(&row).unwrap();
            assert_eq!(sanitized["request"], row["request"], "{host}");
            assert_eq!(
                sanitized["response"]["body"],
                chat_reply(&as_text()),
                "{host}"
            );
        }
    }

    #[test]
    fn a_request_is_cut_where_the_parser_says_so_or_its_length_does() {
        let step = step();
        let text = format!(
            r#"{{"model":"m-1","messages":[{{"role":"user","content":"{}"#,
            planted()
        );
        let read = |edit: &dyn Fn(&mut Value)| {
            let body = serde_json::json!({ "raw": text });
            let mut row = pair("gateway.internal", "/api/chat", body, None);
            edit(&mut row["request"]);
            let sanitized = step.changed(&row).unwrap();
            sanitized["request"]["body"] != row["request"]["body"]
        };
        // Nothing says it was cut.
        assert!(!read(&|_| {}));
        // The parser's mark, and only a true one.
        assert!(read(
            &|request| request["body_truncated"] = serde_json::json!(true)
        ));
        for mark in [
            serde_json::json!(false),
            serde_json::json!(null),
            serde_json::json!("true"),
            serde_json::json!(1),
        ] {
            assert!(
                !read(&|request| request["body_truncated"] = mark.clone()),
                "{mark}"
            );
        }
        // The request's own length: more was sent than was kept.
        let kept = text.len();
        assert!(read(
            &|request| request["content_length"] = serde_json::json!(kept + 1)
        ));
        for length in [
            serde_json::json!(kept),
            serde_json::json!(kept - 1),
            serde_json::json!(0),
            serde_json::json!(null),
            serde_json::json!((kept + 1).to_string()),
            serde_json::json!(-1),
        ] {
            assert!(
                !read(&|request| request["content_length"] = length.clone()),
                "{length}"
            );
        }
        // A request that parsed is read member by member, whatever is said
        // of it.
        let mut row = pair("gateway.internal", "/api/chat", chat(&planted()), None);
        row["request"]["body_truncated"] = serde_json::json!(true);
        assert_eq!(
            step.changed(&row).unwrap()["request"]["body"],
            chat(&as_text())
        );
    }

    #[test]
    fn an_escape_is_put_back_as_it_was_and_never_read_as_part_of_a_value() {
        let step = step();
        let person = removed(Class::Person);
        for text in [
            // Escapes, and a backslash the cut left without its character.
            r#"{"a":"\\\"\/\b\f\n\r\t\u00e9\ud83d\ude00"#,
            r#"{"a":"one\"#,
            r#"{"a":"one\u00"#,
            r#"{"a":"one\u12G4 two\é three\"#,
            // A value with an escape inside it is not one the rules read.
            r#"{"a":"4111 1111\u00201111 1111 and alice\u0040example.com"#,
        ] {
            assert_eq!(step.cut_request(text), text, "{text}");
        }
        // A value that stands right against an escape is found, and the
        // escape is whole after it.
        let text = r#"{"a":"\nalice@example.com\tand\u00204111 1111 1111 1111\u0020"#;
        assert_eq!(
            step.cut_request(text),
            format!(r#"{{"a":"\n{person}\tand\u0020{person}\u0020"#)
        );
        // Read with its escapes in it, the address would take the `n` of the
        // line break with it and leave a backslash in front of the marker.
        let whole = step.rules.sanitize_text(text, &Kind::ALL);
        assert!(whole.contains(&format!(r"\{person}")), "{whole}");

        for (escape, length) in [
            (r"\n", 2),
            (r"\\", 2),
            (r#"\""#, 2),
            (r"\u00e9", 6),
            (r"\u00E9 and more", 6),
            (r"\u00", 2),
            (r"\u00g9", 2),
            (r"\é", 3),
            (r"\", 1),
        ] {
            assert_eq!(escape_length(escape), length, "{escape}");
        }
    }

    #[test]
    fn with_a_persons_values_kept_only_a_key_is_looked_for() {
        let keeping = step_for(Some(
            r#"{"schema_version": "1.0", "classes": {"person": "keep"}}"#,
        ));
        let row = pair(
            "api.openai.com",
            "/v1/chat/completions",
            chat(&planted()),
            Some(chat_reply(&planted())),
        );
        let expected = pair(
            "api.openai.com",
            "/v1/chat/completions",
            chat(&as_other()),
            Some(chat_reply(&as_other())),
        );
        assert_eq!(keeping.changed(&row), Some(expected));

        let cut = format!(r#"{{"model":"m-1","messages":[{{"content":"{}"#, planted());
        let row = cut_short(pair(
            "gateway.internal",
            "/api/chat",
            serde_json::json!({ "raw": cut }),
            None,
        ));
        let sanitized = keeping.changed(&row).unwrap();
        assert_eq!(
            sanitized["request"]["body"]["raw"],
            cut.replace(KEY, &removed(Class::Credential))
        );
    }

    #[test]
    fn a_row_keeps_its_keys_its_numbers_and_its_structure() {
        // The shape of a row before and after: every key, and the type of
        // every value, at every depth.
        fn shape(value: &Value) -> Value {
            match value {
                Value::Object(members) => Value::Object(
                    members
                        .iter()
                        .map(|(name, member)| (name.clone(), shape(member)))
                        .collect(),
                ),
                Value::Array(items) => Value::Array(items.iter().map(shape).collect()),
                Value::String(_) => serde_json::json!("string"),
                other => other.clone(),
            }
        }
        let step = step();
        let body = serde_json::json!({
            "model": "m-1",
            "temperature": 0.2,
            "stream": false,
            "stop": null,
            "messages": [
                {"role": "user", "content": planted()},
                {"role": "assistant", "content": [{"type": "tool_use", "input": {"n": 3, "q": planted()}}]},
            ],
            "tools": [{"name": "search", "description": planted()}],
        });
        let row = pair(
            "api.anthropic.com",
            "/v1/messages",
            body.clone(),
            Some(body),
        );
        for (name, row) in row_shapes(&row) {
            let sanitized = step.changed(&row).unwrap();
            assert_eq!(shape(&sanitized), shape(&row), "{name}");
            assert_ne!(sanitized, row, "{name}");
        }
    }

    // ── a rule that cannot run ──────────────────────────────────────────

    /// The word the failing rule cannot read.
    const UNREADABLE: &str = "unreadable";

    fn failing(rule: Kind) -> TextSanitizer {
        TextSanitizer::failing(&policy(None).unwrap(), rule, UNREADABLE)
    }

    #[test]
    fn a_row_the_step_cannot_finish_is_a_failure_that_names_the_rule_and_the_row() {
        let broken = failing(Kind::Email);
        let whole = step();
        let path = "/v1/chat/completions";
        let readable = pair("api.openai.com", path, chat(&planted()), None);
        let unreadable = format!("{UNREADABLE} {}", planted());
        let stops = pair("api.openai.com", path, chat(&unreadable), None);
        for ((shape, readable), (_, stops)) in
            row_shapes(&readable).into_iter().zip(row_shapes(&stops))
        {
            assert_eq!(
                broken.sanitize(&readable),
                Ok(whole.changed(&readable)),
                "{shape}"
            );

            let failure = broken.sanitize(&stops).unwrap_err();
            assert_eq!(failure.rule, Some(Kind::Email), "{shape}");
            let said = failure.to_string();
            assert!(said.contains(": its email rule failed"), "{shape}: {said}");
            assert!(
                said.ends_with("; the record was not written or sent"),
                "{said}"
            );
            // The row is named by its `interaction_id`, and a legacy pair,
            // which has none, by its timestamp.
            let name = match stops.get("interaction_id").and_then(Value::as_str) {
                Some(id) => format!("could not sanitize interaction {id}: "),
                None => "could not sanitize the record of 2026-12-06T10:00:00.000000Z: ".into(),
            };
            assert!(said.contains(&name), "{shape}: {said}");
            // Nothing the row held is in it, and nothing of the panic's
            // message, which quotes the text.
            for value in PERSON.into_iter().chain([KEY, UNREADABLE, "cannot read"]) {
                assert!(!said.contains(value), "{shape}: {value} in {said}");
                assert!(!format!("{failure:?}").contains(value), "{shape}: {value}");
            }
            // The step itself reads the next row as before: ending the
            // capture is its caller's.
            assert_eq!(
                broken.sanitize(&readable),
                Ok(whole.changed(&readable)),
                "{shape}"
            );
        }
    }

    #[test]
    fn a_rule_fails_only_on_a_string_it_is_run_on() {
        let call = |word: &str| {
            serde_json::json!({
                "model": "m-1",
                "messages": [{"role": "assistant", "content": [
                    {"type": "tool_use", "name": "note", "input": {"text": word}},
                ]}],
            })
        };
        let cut = |word: &str| {
            serde_json::json!({
                "raw": format!(r#"{{"model":"m-1","messages":[{{"role":"user","content":"{word}"#),
            })
        };
        let stream = serde_json::json!({
            "raw": format!("data: {{\"delta\": \"{UNREADABLE}\"}}\n\n"),
        });
        let said = serde_json::json!({"content": UNREADABLE, "value": [UNREADABLE]});

        // The email rule is run on text and on nothing else.
        let email = failing(Kind::Email);
        for (row, stops) in [
            (
                pair("api.anthropic.com", "/v1/messages", chat(UNREADABLE), None),
                true,
            ),
            (
                cut_short(pair(
                    "api.anthropic.com",
                    "/v1/messages",
                    cut(UNREADABLE),
                    None,
                )),
                true,
            ),
            (
                pair(
                    "api.anthropic.com",
                    "/v1/messages",
                    chat("hello"),
                    Some(said.clone()),
                ),
                true,
            ),
            // A tool call's arguments, a request's tools, a streamed reply.
            (
                pair("api.anthropic.com", "/v1/messages", call(UNREADABLE), None),
                false,
            ),
            (
                pair(
                    "api.anthropic.com",
                    "/v1/messages",
                    serde_json::json!({"model": "m-1", "messages": [], "tools": [said.clone()]}),
                    Some(stream.clone()),
                ),
                false,
            ),
        ] {
            assert_eq!(email.sanitize(&row).is_err(), stops, "{row}");
        }
        // A row that is no conversation with a model is not read, so no
        // rule fails on it: it leaves as captured.
        let other = pair("crm.example", "/x", said.clone(), Some(said.clone()));
        assert_eq!(email.sanitize(&other), Ok(None));
        assert_eq!(failing(Kind::Key).sanitize(&other), Ok(None));

        // With a person's values kept, the email rule is run on nothing.
        let keeping = TextSanitizer::failing(
            &policy(Some(
                br#"{"schema_version": "1.0", "classes": {"person": "keep"}}"#.as_slice(),
            ))
            .unwrap(),
            Kind::Email,
            UNREADABLE,
        );
        let row = pair("api.anthropic.com", "/v1/messages", chat(UNREADABLE), None);
        assert!(keeping.sanitize(&row).is_ok());

        // The key rule is run on every string that is read.
        let key = failing(Kind::Key);
        let parsed = |request| pair("api.anthropic.com", "/v1/messages", request, None);
        for row in [
            parsed(chat(UNREADABLE)),
            parsed(call(UNREADABLE)),
            cut_short(parsed(cut(UNREADABLE))),
        ] {
            let failure = key.sanitize(&row).unwrap_err();
            assert_eq!(failure.rule, Some(Kind::Key), "{row}");
            assert!(
                failure.to_string().contains("its key rule failed"),
                "{failure}"
            );
        }
    }

    #[test]
    fn a_failure_says_where_the_step_stopped_once_the_process_keeps_that() {
        // Twice is once: the second call puts no second hook around the
        // first.
        keep_step_failures_out_of_the_log();
        keep_step_failures_out_of_the_log();
        let broken = failing(Kind::Ssn);
        let row = pair("api.openai.com", "/v1/responses", chat(UNREADABLE), None);
        let failure = broken.sanitize(&row).unwrap_err();
        let place = failure.place.clone().expect("the place of the panic");
        assert!(place.starts_with("src/sanitize.rs:"), "{place}");
        let said = failure.to_string();
        assert!(
            said.contains(&format!(": its ssn rule failed at {place}; ")),
            "{said}"
        );
        assert!(!said.contains(UNREADABLE), "{said}");

        // A panic that is not the step's is reported as before, and leaves
        // no place behind for the next failure to give as its own.
        let other: std::thread::Result<()> = panic::catch_unwind(|| panic!("not the step's"));
        assert!(other.is_err());
        assert_eq!(STOPPED_AT.take(), None);
        // Nor does a row the step finishes.
        let readable = pair("api.openai.com", "/v1/responses", chat(&planted()), None);
        assert!(broken.sanitize(&readable).is_ok());
        assert_eq!(STOPPED_AT.take(), None);
        assert!(!IN_STEP.get());
    }

    #[test]
    fn no_rule_is_noted_once_the_rules_of_a_string_are_through() {
        // A failure names the rule that was running. One that is still
        // noted after its string would be named for a failure that came
        // later, between two rules.
        let rules = TextRules::new().unwrap();
        let glued = "AKIAIOSFODNN7EXAMPLE4111111111111111";
        for text in ["", "nothing to find", &planted(), glued] {
            for kinds in [&Kind::ALL[..], &KEY_ALONE[..]] {
                let _ = rules.sanitize_text(text, kinds);
                assert_eq!(RULE.get(), None, "{text}");
            }
        }
    }

    #[test]
    fn a_failure_outside_a_rule_says_so() {
        let failure = StepFailure {
            record: record_name(&serde_json::json!({})),
            rule: None,
            place: None,
        };
        assert_eq!(
            failure.to_string(),
            "the record step could not sanitize a record with no interaction_id: \
             it failed outside its rules; the record was not written or sent"
        );
    }

    #[test]
    fn a_row_is_named_only_in_the_shapes_the_collector_writes() {
        let unnamed = "a record with no interaction_id";
        let long = "a".repeat(65);
        for (row, name) in [
            (
                serde_json::json!({
                    "interaction_id": "railmon-0123456789abcdef",
                    "timestamp": "2026-12-06T10:00:00Z",
                }),
                "interaction railmon-0123456789abcdef",
            ),
            (
                serde_json::json!({"timestamp": "2026-12-06T10:00:00.000000+00:00"}),
                "the record of 2026-12-06T10:00:00.000000+00:00",
            ),
            // Text in either place that is not in the collector's shape is
            // not written, whatever it is.
            (
                serde_json::json!({"interaction_id": EMAIL, "timestamp": "call me today"}),
                unnamed,
            ),
            (
                serde_json::json!({"interaction_id": "two words", "timestamp": CARD}),
                unnamed,
            ),
            (serde_json::json!({"interaction_id": long}), unnamed),
            (
                serde_json::json!({"interaction_id": "", "timestamp": ""}),
                unnamed,
            ),
            (
                serde_json::json!({"interaction_id": 7, "timestamp": 1_796_551_200}),
                unnamed,
            ),
            (
                serde_json::json!({"raw": {"interaction_id": "railmon-0123"}}),
                unnamed,
            ),
            (serde_json::json!(null), unnamed),
        ] {
            assert_eq!(record_name(&row), name, "{row}");
        }
    }

    #[test]
    fn the_refusal_of_raw_mode_names_the_two_settings_that_turn_the_step_off() {
        let said = raw_mode_refusal();
        assert!(said.starts_with("--mode raw "), "{said}");
        assert!(
            said.contains("free_text_detection.enabled: false"),
            "{said}"
        );
        assert!(said.contains("RAIL_SANITIZE=off"), "{said}");
    }
}
