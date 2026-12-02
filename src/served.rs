//! Keyed digests of the values the agent was served (DR-337 part 2, §4.1).
//!
//! With `RAIL_FILE_CONTENT=on`, the collector walks the JSON body of every
//! captured response from a host that is not a model provider (an MCP tool
//! result's text parsed as JSON when it is JSON) and keeps each string or
//! number leaf that, after [`normalize_tokens`], is 6 to 256 characters and
//! 1 to 8 tokens. It stores `HMAC-SHA256(install key, the tokens)` (and, for
//! a value made only of digits and separators, the HMAC of its digits too)
//! with every *source* it was served under: `{host, method, field}` for
//! HTTP, `{server, tool, field}` for an MCP tool result, where `field` is
//! the JSON field path (`email`, `profiles[].ref`). No URL path, value or
//! body is kept.
//!
//! `railmon files` (tools/listen/file_content.py) reads each file the agent
//! writes, digests its tokens the same way and reports the sources found.
//! Both sides share one normalization, pinned by
//! `schemas/vectors/content-tokens.json`.
//!
//! The install key (`content.key`, 32 random bytes) is generated once in
//! the state directory, 0600, and never logged. `served.json` beside it is
//! rewritten at most every few seconds, 0600, and read back at start, so a
//! restart keeps what was served. Past [`MAX_VALUES`] the least recently
//! served values go first: `evicted` counts them and `evicted_through` is
//! the latest time (Unix seconds) any of them was last served. The reader
//! says `served_truncated` for a read of a file modified less than 24 hours
//! after that time (a value the agent could have taken from a response that
//! recent may be gone); a file written later than that is read as `read`,
//! since what it holds from an evicted value would be a day old or more.
//! Each row of `values` is `[digest, [source, ...], last served]`.

use anyhow::{Context, Result};
use icu_normalizer::ComposingNormalizerBorrowed;
use icu_properties::props::{GeneralCategory, GeneralCategoryGroup};
use icu_properties::CodePointMapData;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const SCHEMA_VERSION: &str = "railmon-served/1";
pub const SERVED_FILE: &str = "served.json";
pub const KEY_FILE: &str = "content.key";

/// Values kept; past it the least recently served go first.
pub const MAX_VALUES: usize = 65_536;
/// Distinct sources kept. Past it a value served under a new source is
/// kept under the sources it already had, or not at all.
const MAX_SOURCES: usize = 4_096;
/// Sources remembered per value.
const MAX_SOURCES_PER_VALUE: usize = 16;
/// Leaves looked at per response, and how deep.
const MAX_LEAVES: usize = 4_096;
const MAX_DEPTH: usize = 32;
/// A field path longer than this is not a field name anyone reads.
const MAX_FIELD: usize = 256;
/// What a matched value must be after normalization.
const MIN_CHARS: usize = 6;
const MAX_CHARS: usize = 256;
const MAX_TOKENS: usize = 8;
/// The fastest the file is rewritten, whatever the flush interval.
const MIN_WRITE_INTERVAL: Duration = Duration::from_secs(5);

/// Model providers' hosts: their responses are the model's output, which
/// is not a value the agent was served by an API or tool. The same hosts
/// as the scanner's CANONICAL_LLM_HOSTS.
const MODEL_HOSTS: [&str; 6] = [
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "api.mistral.ai",
    "api.cohere.com",
    "bedrock-runtime.amazonaws.com",
];

/// Model API paths, for a provider behind another host (a proxy, a local
/// model server).
const MODEL_PATHS: [&str; 6] = [
    "/messages",
    "/chat/completions",
    "/completions",
    "/responses",
    ":generatecontent",
    ":streamgeneratecontent",
];

// ── §4.2 tokens ──────────────────────────────────────────────────────────

fn category(c: char) -> GeneralCategory {
    CodePointMapData::<GeneralCategory>::new().get(c)
}

fn punctuation(c: char) -> bool {
    GeneralCategoryGroup::Punctuation.contains(category(c))
}

/// NFKC, lower case, split on whitespace (Unicode White_Space), and
/// punctuation (general category P*) stripped from each token's ends; a
/// token that was only punctuation is gone.
pub fn normalize_tokens(text: &str) -> Vec<String> {
    let folded = ComposingNormalizerBorrowed::new_nfkc()
        .normalize(text)
        .to_lowercase();
    folded
        .split(char::is_whitespace)
        .map(|word| word.trim_matches(punctuation))
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Only digits and separators (punctuation or symbols), with a digit.
pub fn numeric(token: &str) -> bool {
    let mut digit = false;
    for c in token.chars() {
        let gc = category(c);
        if gc == GeneralCategory::DecimalNumber {
            digit = true;
        } else if !(GeneralCategoryGroup::Punctuation.contains(gc)
            || GeneralCategoryGroup::Symbol.contains(gc))
        {
            return false;
        }
    }
    digit
}

pub fn digits(token: &str) -> String {
    token
        .chars()
        .filter(|&c| category(c) == GeneralCategory::DecimalNumber)
        .collect()
}

fn matchable(text: &str) -> bool {
    (MIN_CHARS..=MAX_CHARS).contains(&text.chars().count())
}

/// What a served value is stored under: its normalized tokens joined by one
/// space, and for a value made only of digits and separators, its digits
/// alone. Empty when it is too short, too long or too many tokens.
pub fn value_messages(value: &str) -> Vec<String> {
    let words = normalize_tokens(value);
    if words.is_empty() || words.len() > MAX_TOKENS {
        return Vec::new();
    }
    let mut out = Vec::new();
    let joined = words.join(" ");
    if matchable(&joined) {
        out.push(joined);
    }
    if words.iter().all(|w| numeric(w)) {
        let number: String = words.iter().map(|w| digits(w)).collect();
        if matchable(&number) && !out.contains(&number) {
            out.push(number);
        }
    }
    out
}

/// HMAC-SHA256 (RFC 2104), from the sha2 the crate already builds.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner);
    outer.finalize().into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

// ── sources ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Source {
    Http {
        host: String,
        method: String,
        field: String,
    },
    Mcp {
        server: String,
        tool: String,
        field: String,
    },
}

impl Source {
    fn to_json(&self) -> Value {
        match self {
            Source::Http {
                host,
                method,
                field,
            } => json!({"host": host, "method": method, "field": field}),
            Source::Mcp {
                server,
                tool,
                field,
            } => json!({"server": server, "tool": tool, "field": field}),
        }
    }

    fn from_json(value: &Value) -> Option<Self> {
        let text = |key: &str| value.get(key).and_then(Value::as_str).map(str::to_owned);
        let field = text("field")?;
        if let (Some(host), Some(method)) = (text("host"), text("method")) {
            return Some(Source::Http {
                host,
                method,
                field,
            });
        }
        Some(Source::Mcp {
            server: text("server")?,
            tool: text("tool")?,
            field,
        })
    }

    fn with_field(&self, field: String) -> Self {
        match self {
            Source::Http { host, method, .. } => Source::Http {
                host: host.clone(),
                method: method.clone(),
                field,
            },
            Source::Mcp { server, tool, .. } => Source::Mcp {
                server: server.clone(),
                tool: tool.clone(),
                field,
            },
        }
    }
}

// ── walking a response ───────────────────────────────────────────────────

/// Each string or number leaf of `value` with its field path: object keys
/// joined by `.`, an array element as `[]` (`profiles[].ref`); a scalar
/// body is `$`.
pub fn leaves(value: &Value, out: &mut Vec<(String, String)>) {
    walk(value, &mut String::new(), 0, out);
}

fn walk(value: &Value, path: &mut String, depth: usize, out: &mut Vec<(String, String)>) {
    if out.len() >= MAX_LEAVES || depth > MAX_DEPTH {
        return;
    }
    match value {
        Value::String(text) => push_leaf(path, text.clone(), out),
        Value::Number(number) => push_leaf(path, number.to_string(), out),
        Value::Array(items) => {
            let len = path.len();
            path.push_str("[]");
            for item in items {
                walk(item, path, depth + 1, out);
            }
            path.truncate(len);
        }
        Value::Object(map) => {
            let len = path.len();
            for (key, item) in map {
                if schema_key(key) {
                    if !path.is_empty() {
                        path.push('.');
                    }
                    path.push_str(key);
                } else {
                    // A key that is data (an email, a phone, an id) names
                    // nothing: the map's values are one field, `{}`, as an
                    // array's are `[]`, and the key never reaches the bundle.
                    path.push_str("{}");
                }
                walk(item, path, depth + 1, out);
                path.truncate(len);
            }
        }
        Value::Bool(_) | Value::Null => {}
    }
}

/// A key a schema would name a field by: an identifier (`email`,
/// `phone_number`, `x-request-id`) of at most 64 characters, with at most
/// three digits in all, so `line2` and `ipv4` are names while an email, a
/// phone number, a UUID, a timestamp or a numeric id are data. A key that
/// is a person's name spelled as an identifier (`rosa_galloway`) still
/// passes: no rule tells it from a field name.
pub fn schema_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    key.len() <= 64
        && (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        && key.chars().filter(char::is_ascii_digit).count() <= 3
}

fn push_leaf(path: &str, text: String, out: &mut Vec<(String, String)>) {
    let field = if path.is_empty() { "$" } else { path };
    if field.chars().count() <= MAX_FIELD && text.chars().count() <= 4 * MAX_CHARS {
        out.push((field.to_owned(), text));
    }
}

/// A captured body as JSON: the object the pipeline parsed, or its `raw`
/// text parsed (a top-level array), or each `data:` line of an
/// event-stream that is JSON.
fn body_documents(body: Option<&Value>) -> Vec<Value> {
    let Some(body) = body else {
        return Vec::new();
    };
    let raw = match body {
        Value::Object(map) if map.len() == 1 && map.get("raw").is_some_and(Value::is_string) => {
            map["raw"].as_str().unwrap_or_default()
        }
        Value::Object(_) => return vec![body.clone()],
        Value::String(text) => text.as_str(),
        _ => return Vec::new(),
    };
    if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
        return if parsed.is_object() || parsed.is_array() {
            vec![parsed]
        } else {
            Vec::new()
        };
    }
    raw.lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .filter_map(|data| serde_json::from_str::<Value>(data.trim()).ok())
        .filter(|v| v.is_object() || v.is_array())
        .collect()
}

/// The tool an MCP `tools/call` request names.
fn mcp_tool(request: Option<&Value>) -> Option<String> {
    let documents = body_documents(request.and_then(|r| r.get("body")));
    let call = documents.first()?;
    if call.get("method").and_then(Value::as_str) != Some("tools/call") {
        return None;
    }
    call.get("params")?
        .get("name")?
        .as_str()
        .filter(|name| !name.is_empty() && name.len() <= MAX_FIELD)
        .map(str::to_owned)
}

/// The leaves of an MCP tool result: each text content parsed as JSON when
/// it is JSON (else the text itself, as `content[].text`), and
/// `structuredContent`, with paths relative to the result's data.
fn mcp_leaves(documents: &[Value], out: &mut Vec<(String, String)>) {
    for document in documents {
        let Some(result) = document.get("result") else {
            continue;
        };
        for item in result
            .get("content")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if item.get("type").and_then(Value::as_str) != Some("text") {
                continue;
            }
            let Some(text) = item.get("text").and_then(Value::as_str) else {
                continue;
            };
            match serde_json::from_str::<Value>(text) {
                Ok(parsed @ (Value::Object(_) | Value::Array(_))) => leaves(&parsed, out),
                _ => push_leaf("content[].text", text.to_owned(), out),
            }
        }
        if let Some(structured) = result.get("structuredContent") {
            leaves(structured, out);
        }
    }
}

/// Whether a response body is a model API's: a chat or text completion
/// (`choices`, `object: chat.completion*`), a Responses API reply
/// (`object: response`, `output`), an Anthropic message or its stream
/// events (`type: message` with `role: assistant`, `message_*`,
/// `content_block_*`), or Gemini's `candidates`.
fn model_reply(documents: &[Value]) -> bool {
    documents.iter().any(|doc| {
        let text = |key: &str| doc.get(key).and_then(Value::as_str).unwrap_or("");
        let object = text("object");
        let kind = text("type");
        doc.get("choices").is_some_and(Value::is_array)
            || doc.get("candidates").is_some_and(Value::is_array)
            || object.starts_with("chat.completion")
            || object == "text_completion"
            || (object == "response" && doc.get("output").is_some())
            || (kind == "message" && text("role") == "assistant")
            || kind.starts_with("message_")
            || kind.starts_with("content_block_")
            || kind.starts_with("response.")
    })
}

/// A known model provider's host, or a model API path whose reply is
/// shaped like a model's (a proxy or a local model server). A path alone
/// isn't enough: Microsoft Graph's `/v1.0/me/messages` and Gmail's
/// `/users/me/messages` end the same way and serve mail.
fn model_provider(host: &str, path: &str, documents: &[Value]) -> bool {
    let host = host.to_ascii_lowercase();
    let host = host.split(':').next().unwrap_or("");
    if MODEL_HOSTS.contains(&host)
        || (host.starts_with("bedrock-runtime.") && host.ends_with(".amazonaws.com"))
    {
        return true;
    }
    let path = path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    MODEL_PATHS.iter().any(|p| path.ends_with(p)) && model_reply(documents)
}

// ── the store ────────────────────────────────────────────────────────────

struct Entry {
    sources: Vec<u32>,
    seq: u64,
    /// When it was last served, in Unix seconds.
    served_at: u64,
}

pub struct ServedValues {
    dir: PathBuf,
    key: [u8; 32],
    started_at: String,
    sources: Vec<Source>,
    source_index: HashMap<Source, u32>,
    values: HashMap<[u8; 32], Entry>,
    order: BTreeMap<u64, [u8; 32]>,
    seq: u64,
    evicted: u64,
    /// The latest `served_at` of any evicted value: a value last served
    /// after it is still kept. 0 when nothing was evicted.
    evicted_through: u64,
    dirty: bool,
    interval: Duration,
    last_write: Instant,
}

impl ServedValues {
    /// Opens (or makes) the state directory and its key, reads back what an
    /// earlier run kept, and writes the file once, so `railmon files` can
    /// tell a collector that runs from none (`no_tap`). The key is the one
    /// thing that must work: without it nothing can be matched.
    pub fn open(dir: &Path, interval: Duration) -> Result<Self> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("creating {}", dir.display()))?;
        let key = install_key(dir)?;
        let mut store = Self {
            dir: dir.to_path_buf(),
            key,
            started_at: now(),
            sources: Vec::new(),
            source_index: HashMap::new(),
            values: HashMap::new(),
            order: BTreeMap::new(),
            seq: 0,
            evicted: 0,
            evicted_through: 0,
            dirty: true,
            interval: interval.max(MIN_WRITE_INTERVAL),
            last_write: Instant::now(),
        };
        let path = dir.join(SERVED_FILE);
        match std::fs::read(&path) {
            Ok(bytes) => {
                if !serde_json::from_slice::<Value>(&bytes)
                    .is_ok_and(|previous| store.restore(&previous))
                {
                    log::warn!(
                        "served values {} are not ones this collector wrote; starting them over",
                        path.display()
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => log::warn!(
                "reading served values {}: {error}; starting them over",
                path.display()
            ),
        }
        store.write_logged();
        Ok(store)
    }

    fn restore(&mut self, previous: &Value) -> bool {
        if previous.get("schema_version").and_then(Value::as_str) != Some(SCHEMA_VERSION) {
            return false;
        }
        let (Some(sources), Some(values)) = (
            previous.get("sources").and_then(Value::as_array),
            previous.get("values").and_then(Value::as_array),
        ) else {
            return false;
        };
        let sources: Vec<Option<Source>> = sources.iter().map(Source::from_json).collect();
        for row in values {
            let Some(digest) = row.get(0).and_then(Value::as_str).and_then(unhex) else {
                continue;
            };
            let served_at = row.get(2).and_then(Value::as_u64).unwrap_or(0);
            for index in row
                .get(1)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_u64)
            {
                if let Some(Some(source)) = sources.get(index as usize) {
                    self.insert(digest, source.clone(), served_at);
                }
            }
        }
        if let Some(started_at) = previous
            .get("started_at")
            .and_then(Value::as_str)
            .filter(|s| chrono::DateTime::parse_from_rfc3339(s).is_ok())
        {
            self.started_at = started_at.to_owned();
        }
        self.evicted = self
            .evicted
            .saturating_add(previous.get("evicted").and_then(Value::as_u64).unwrap_or(0));
        self.evicted_through = self.evicted_through.max(
            previous
                .get("evicted_through")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        );
        true
    }

    /// Notes one forwarded interaction: the legacy-http pair, or the
    /// RuntimeInteraction row (whose `raw` is that pair).
    pub fn note(&mut self, interaction: &Value) {
        let pair = interaction
            .get("raw")
            .filter(|raw| raw.get("response").is_some())
            .unwrap_or(interaction);
        let Some(response) = pair.get("response").filter(|v| v.is_object()) else {
            return;
        };
        let status = response
            .get("status_code")
            .or_else(|| response.get("status"))
            .and_then(|s| {
                s.as_i64()
                    .or_else(|| s.as_str().and_then(|t| t.trim().parse().ok()))
            });
        if !matches!(status, Some(code) if (200..300).contains(&code)) {
            return;
        }
        let request = pair.get("request").filter(|v| v.is_object());
        let (path, destination) = crate::interaction::path_and_destination(request);
        let Some(host) = crate::observed::normalize_host(&destination) else {
            return;
        };
        let documents = body_documents(response.get("body"));
        if documents.is_empty() || model_provider(&host, &path, &documents) {
            return;
        }
        let mut found = Vec::new();
        let source = match mcp_tool(request) {
            Some(tool) => {
                mcp_leaves(&documents, &mut found);
                Source::Mcp {
                    server: host,
                    tool,
                    field: String::new(),
                }
            }
            None => {
                for document in &documents {
                    leaves(document, &mut found);
                }
                let method = request
                    .and_then(|r| r.get("method"))
                    .and_then(Value::as_str)
                    .map(str::to_uppercase)
                    .filter(|m| !m.is_empty())
                    .unwrap_or_else(|| "UNKNOWN".into());
                Source::Http {
                    host,
                    method,
                    field: String::new(),
                }
            }
        };
        let served_at = unix_now();
        for (field, text) in found {
            for message in value_messages(&text) {
                let digest = hmac_sha256(&self.key, message.as_bytes());
                self.insert(digest, source.with_field(field.clone()), served_at);
            }
        }
    }

    fn insert(&mut self, digest: [u8; 32], source: Source, served_at: u64) {
        let index = match self.source_index.get(&source) {
            Some(&index) => Some(index),
            None if self.sources.len() < MAX_SOURCES => {
                let index = self.sources.len() as u32;
                self.source_index.insert(source.clone(), index);
                self.sources.push(source);
                Some(index)
            }
            None => None,
        };
        self.seq += 1;
        let seq = self.seq;
        match self.values.get_mut(&digest) {
            Some(entry) => {
                self.order.remove(&entry.seq);
                entry.seq = seq;
                entry.served_at = entry.served_at.max(served_at);
                if let Some(index) = index {
                    if !entry.sources.contains(&index)
                        && entry.sources.len() < MAX_SOURCES_PER_VALUE
                    {
                        entry.sources.push(index);
                        entry.sources.sort_unstable();
                    }
                }
            }
            None => {
                let Some(index) = index else {
                    return;
                };
                if self.values.len() >= MAX_VALUES {
                    if let Some((_, oldest)) = self.order.pop_first() {
                        if let Some(gone) = self.values.remove(&oldest) {
                            self.evicted_through = self.evicted_through.max(gone.served_at);
                        }
                        self.evicted = self.evicted.saturating_add(1);
                    }
                }
                self.values.insert(
                    digest,
                    Entry {
                        sources: vec![index],
                        seq,
                        served_at,
                    },
                );
            }
        }
        self.order.insert(seq, digest);
        self.dirty = true;
    }

    pub fn write_if_due(&mut self) {
        if self.dirty && self.last_write.elapsed() >= self.interval {
            self.write_logged();
        }
    }

    pub fn finish(&mut self) {
        if self.dirty {
            self.write_logged();
        }
    }

    fn write_logged(&mut self) {
        if let Err(error) = self.write() {
            log::warn!("writing served values: {error:#}");
        }
    }

    fn document(&self) -> Value {
        // Only the sources a kept value names, renumbered.
        let mut renumber: HashMap<u32, usize> = HashMap::new();
        let mut sources = Vec::new();
        let mut values = Vec::with_capacity(self.order.len());
        for digest in self.order.values() {
            let entry = &self.values[digest];
            let indexes: Vec<usize> = entry
                .sources
                .iter()
                .map(|&i| {
                    *renumber.entry(i).or_insert_with(|| {
                        sources.push(self.sources[i as usize].to_json());
                        sources.len() - 1
                    })
                })
                .collect();
            values.push(json!([hex(digest), indexes, entry.served_at]));
        }
        json!({
            "schema_version": SCHEMA_VERSION,
            "source": "railmon collect",
            "started_at": self.started_at,
            "generated_at": now(),
            "evicted": self.evicted,
            "evicted_through": self.evicted_through,
            "sources": sources,
            "values": values,
        })
    }

    fn write(&mut self) -> Result<()> {
        let path = self.dir.join(SERVED_FILE);
        let tmp = self.dir.join(format!("{SERVED_FILE}.tmp"));
        match std::fs::remove_file(&tmp) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(error).with_context(|| format!("removing {}", tmp.display()));
            }
            _ => {}
        }
        {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .with_context(|| format!("creating {}", tmp.display()))?;
            file.write_all(serde_json::to_string(&self.document())?.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp, &path)
            .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))?;
        self.dirty = false;
        self.last_write = Instant::now();
        Ok(())
    }

    #[cfg(test)]
    fn key(&self) -> [u8; 32] {
        self.key
    }
}

/// The install key: read, or made once. Made under a private temporary
/// name and hard-linked into place, so two processes starting together
/// both end up with the one that landed, whole.
fn install_key(dir: &Path) -> Result<[u8; 32]> {
    let path = dir.join(KEY_FILE);
    if let Some(key) = read_key(&path)? {
        return Ok(key);
    }
    let mut key = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut key))
        .context("reading /dev/urandom for the install key")?;
    let tmp = dir.join(format!("{KEY_FILE}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(&key)?;
        file.sync_all()?;
    }
    let linked = std::fs::hard_link(&tmp, &path);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(key),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            read_key(&path)?.with_context(|| format!("{} is not a 32-byte key", path.display()))
        }
        Err(error) => Err(error).with_context(|| format!("creating {}", path.display())),
    }
}

fn read_key(path: &Path) -> Result<Option<[u8; 32]>> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let key: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                anyhow::anyhow!(
                    "{} is not a 32-byte key; remove it to make a new one",
                    path.display()
                )
            })?;
            Ok(Some(key))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// `RAIL_FILE_CONTENT`: `on`, or anything else (the default `off`).
pub fn enabled_from(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.trim().eq_ignore_ascii_case("on"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../schemas/vectors/content-tokens.json")).unwrap()
    }

    #[test]
    fn tokens_are_what_the_shared_vectors_say() {
        let file = vectors();
        let cases = file["tokens"].as_array().unwrap();
        assert!(!cases.is_empty());
        for case in cases {
            let id = &case["id"];
            let text = case["text"].as_str().unwrap();
            let want: Vec<String> = case["tokens"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t.as_str().unwrap().to_owned())
                .collect();
            assert_eq!(normalize_tokens(text), want, "{id}");
            let messages: Vec<String> = case["messages"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t.as_str().unwrap().to_owned())
                .collect();
            assert_eq!(value_messages(text), messages, "{id} messages");
        }
    }

    #[test]
    fn digests_are_what_the_shared_vectors_say() {
        let file = vectors();
        let key = file["hmac"]["key_hex"].as_str().and_then(unhex).unwrap();
        for case in file["hmac"]["cases"].as_array().unwrap() {
            let message = case["message"].as_str().unwrap();
            assert_eq!(
                hex(&hmac_sha256(&key, message.as_bytes())),
                case["digest_hex"].as_str().unwrap(),
                "{message}"
            );
        }
        // RFC 4231 test case 2, for the HMAC itself.
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    fn pair(host: &str, method: &str, path: &str, status: i64, body: Value) -> Value {
        json!({
            "request": {"method": method, "path": path, "headers": {"Host": host}},
            "response": {"status_code": status, "body": body},
        })
    }

    fn served(dir: &Path) -> Value {
        serde_json::from_slice(&std::fs::read(dir.join(SERVED_FILE)).unwrap()).unwrap()
    }

    fn sources_of(doc: &Value, key: &[u8; 32], value: &str) -> Vec<Value> {
        let mut out = Vec::new();
        for message in value_messages(value) {
            let digest = hex(&hmac_sha256(key, message.as_bytes()));
            for row in doc["values"].as_array().unwrap() {
                if row[0] == digest.as_str() {
                    for index in row[1].as_array().unwrap() {
                        let source = doc["sources"][index.as_u64().unwrap() as usize].clone();
                        if !out.contains(&source) {
                            out.push(source);
                        }
                    }
                }
            }
        }
        out
    }

    #[test]
    fn a_profile_response_keeps_each_field_under_its_source() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = ServedValues::open(dir.path(), Duration::ZERO).unwrap();
        store.note(&pair(
            "crm.example:443",
            "get",
            "/v1/customers/rosa-galloway?x=1",
            200,
            json!({"name": "Rosa Galloway", "email": "rosa.galloway57@example.com",
                   "phone": "+1-202-555-0157", "age": 41, "ref": "A-12",
                   "profiles": [{"ref": "TICKET-88412"}], "vip": true}),
        ));
        store.finish();
        let doc = served(dir.path());
        let key = store.key();
        assert_eq!(
            sources_of(&doc, &key, "Rosa Galloway"),
            vec![json!({"host": "crm.example", "method": "GET", "field": "name"})]
        );
        assert_eq!(
            sources_of(&doc, &key, "+1 (202) 555 0157"),
            vec![json!({"host": "crm.example", "method": "GET", "field": "phone"})]
        );
        assert_eq!(
            sources_of(&doc, &key, "ticket-88412"),
            vec![json!({"host": "crm.example", "method": "GET", "field": "profiles[].ref"})]
        );
        // The name, the email, the phone (its tokens and its digits) and the
        // nested ref; the age and the short ref are too short to match.
        assert_eq!(doc["values"].as_array().unwrap().len(), 5);
        let text = std::fs::read_to_string(dir.path().join(SERVED_FILE)).unwrap();
        for leaked in ["galloway", "customers", "rosa"] {
            assert!(!text.to_lowercase().contains(leaked), "{leaked} in {text}");
        }
        use std::os::unix::fs::PermissionsExt;
        for name in [SERVED_FILE, KEY_FILE] {
            let mode = std::fs::metadata(dir.path().join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }
    }

    #[test]
    fn an_mcp_tool_result_is_kept_under_server_tool_and_field() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = ServedValues::open(dir.path(), Duration::ZERO).unwrap();
        let profile = json!({"email": "rosa.galloway57@example.com"}).to_string();
        let result = json!({"jsonrpc": "2.0", "id": 3, "result": {"content": [
            {"type": "text", "text": profile},
            {"type": "text", "text": "Rosa Galloway"},
        ]}});
        let mut interaction = pair(
            "mcp.example",
            "POST",
            "/mcp",
            200,
            json!({"raw": format!("event: message\ndata: {result}\n\n")}),
        );
        interaction["request"]["body"] = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                                "params": {"name": "get_profile", "arguments": {}}});
        store.note(&interaction);
        store.finish();
        let doc = served(dir.path());
        assert_eq!(
            sources_of(&doc, &store.key(), "rosa.galloway57@example.com"),
            vec![json!({"server": "mcp.example", "tool": "get_profile", "field": "email"})]
        );
        assert_eq!(
            sources_of(&doc, &store.key(), "Rosa Galloway"),
            vec![
                json!({"server": "mcp.example", "tool": "get_profile", "field": "content[].text"})
            ]
        );
    }

    fn all_sources(doc: &Value) -> Vec<String> {
        doc["sources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["field"].as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn a_map_keyed_by_data_is_one_field_and_its_keys_never_leave() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = ServedValues::open(dir.path(), Duration::ZERO).unwrap();
        store.note(&pair(
            "crm.example",
            "GET",
            "/x",
            200,
            json!({
                "customers": {"alice@acme.com": {"ssn": "123-45-6789", "name": "Alice Acme"}},
                "by_phone": {"+12025550157": {"note": "called back twice"}},
                "by_id": {"3f2a9c1e-8b7d-4e2f-9a1b-2c3d4e5f6a7b": {"city": "Springfield"},
                          "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d": {"city": "Shelbyville"},
                          "123456": {"city": "Ogdenville"}},
                "line2": "Apartment 4B Main",
            }),
        ));
        store.finish();
        let doc = served(dir.path());
        let mut fields = all_sources(&doc);
        fields.sort();
        assert_eq!(
            fields,
            vec![
                "by_id{}.city",
                "by_phone{}.note",
                "customers{}.name",
                "customers{}.ssn",
                "line2"
            ]
        );
        let text = std::fs::read_to_string(dir.path().join(SERVED_FILE)).unwrap();
        for key in [
            "alice",
            "acme",
            "12025550157",
            "3f2a9c1e",
            "a1b2c3d4",
            "123456",
        ] {
            assert!(!text.contains(key), "{key} in {text}");
        }
        for key in [
            "email",
            "phone_number",
            "x-request-id",
            "line2",
            "_id",
            "ipv4",
        ] {
            assert!(schema_key(key), "{key}");
        }
        for key in [
            "alice@acme.com",
            "+12025550157",
            "2026-12-02",
            "123456",
            "",
            "a b",
            "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
            "user_20261202",
        ] {
            assert!(!schema_key(key), "{key}");
        }
    }

    #[test]
    fn a_mail_listing_is_kept_and_a_proxied_model_reply_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = ServedValues::open(dir.path(), Duration::ZERO).unwrap();
        // Microsoft Graph's and Gmail's mail listings end in /messages.
        store.note(&pair(
            "graph.microsoft.com",
            "GET",
            "/v1.0/me/messages?$top=5",
            200,
            json!({"value": [{"subject": "Quarterly numbers attached",
                              "from": {"emailAddress": {"address": "rosa@example.com"}}}]}),
        ));
        store.note(&pair(
            "gmail.googleapis.com",
            "GET",
            "/gmail/v1/users/me/messages",
            200,
            json!({"messages": [{"id": "18c2f0a9", "threadId": "thread-abcdef"}]}),
        ));
        // The same path on a proxy, answered by a model: skipped.
        let openai = json!({"object": "chat.completion", "choices": [
            {"message": {"role": "assistant", "content": "Model Only Phrase"}}]});
        let anthropic = json!({"type": "message", "role": "assistant",
                               "content": [{"type": "text", "text": "Model Only Phrase"}]});
        let responses = json!({"object": "response", "output": [{"type": "message",
            "content": [{"type": "output_text", "text": "Model Only Phrase"}]}]});
        store.note(&pair(
            "llm-proxy.internal",
            "POST",
            "/v1/chat/completions",
            200,
            openai,
        ));
        store.note(&pair(
            "llm-proxy.internal",
            "POST",
            "/v1/messages",
            200,
            anthropic,
        ));
        store.note(&pair(
            "llm-proxy.internal",
            "POST",
            "/v1/responses",
            200,
            responses,
        ));
        let stream = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"role\":\"assistant\"}}\n\n\
                      event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"Model Only Phrase\"}}\n\n";
        store.note(&pair(
            "llm-proxy.internal",
            "POST",
            "/v1/messages",
            200,
            json!({"raw": stream}),
        ));
        store.finish();
        let doc = served(dir.path());
        let hosts: std::collections::BTreeSet<&str> = doc["sources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["host"].as_str().unwrap())
            .collect();
        assert_eq!(
            hosts.into_iter().collect::<Vec<_>>(),
            vec!["gmail.googleapis.com", "graph.microsoft.com"]
        );
        assert_eq!(
            sources_of(&doc, &store.key(), "Quarterly numbers attached"),
            vec![
                json!({"host": "graph.microsoft.com", "method": "GET", "field": "value[].subject"})
            ]
        );
        assert!(sources_of(&doc, &store.key(), "Model Only Phrase").is_empty());
    }

    #[test]
    fn model_output_errors_and_runtime_rows_are_handled() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = ServedValues::open(dir.path(), Duration::ZERO).unwrap();
        let body = json!({"email": "rosa.galloway57@example.com"});
        store.note(&pair(
            "api.anthropic.com",
            "POST",
            "/v1/messages",
            200,
            body.clone(),
        ));
        // A local model server: its path and a model-shaped reply.
        store.note(&pair(
            "llm.local:8080",
            "POST",
            "/v1/chat/completions",
            200,
            json!({"object": "chat.completion",
                   "choices": [{"message": {"role": "assistant",
                                            "content": "rosa.galloway57@example.com"}}]}),
        ));
        store.note(&pair("crm.example", "GET", "/x", 404, body.clone()));
        store.finish();
        assert!(served(dir.path())["values"].as_array().unwrap().is_empty());
        // A RuntimeInteraction row carries the pair in `raw`.
        let row = json!({"request": {"method": "GET", "path": "/x", "destination": "crm.example"},
                         "response": {"status": 200},
                         "raw": pair("crm.example", "GET", "/x", 200, body)});
        store.note(&row);
        store.finish();
        assert_eq!(
            sources_of(
                &served(dir.path()),
                &store.key(),
                "rosa.galloway57@example.com"
            ),
            vec![json!({"host": "crm.example", "method": "GET", "field": "email"})]
        );
    }

    #[test]
    fn values_and_the_key_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = ServedValues::open(dir.path(), Duration::ZERO).unwrap();
        store.note(&pair(
            "crm.example",
            "GET",
            "/x",
            200,
            json!({"email": "rosa@example.com"}),
        ));
        store.finish();
        let key = store.key();
        drop(store);
        let mut again = ServedValues::open(dir.path(), Duration::ZERO).unwrap();
        assert_eq!(again.key(), key);
        again.finish();
        assert_eq!(
            sources_of(&served(dir.path()), &key, "rosa@example.com"),
            vec![json!({"host": "crm.example", "method": "GET", "field": "email"})]
        );
    }

    #[test]
    fn past_the_cap_the_least_recently_served_go_first() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = ServedValues::open(dir.path(), Duration::ZERO).unwrap();
        let source = Source::Http {
            host: "h".into(),
            method: "GET".into(),
            field: "f".into(),
        };
        for i in 0..MAX_VALUES as u32 + 2 {
            let mut digest = [0u8; 32];
            digest[..4].copy_from_slice(&i.to_be_bytes());
            store.insert(digest, source.clone(), 1_000 + u64::from(i));
            if i == 2 {
                // Served again: no longer the least recent.
                store.insert([0u8; 32], source.clone(), 5_000);
            }
        }
        assert_eq!(store.values.len(), MAX_VALUES);
        assert_eq!(store.evicted, 2);
        assert!(store.values.contains_key(&[0u8; 32]));
        let mut one = [0u8; 32];
        one[..4].copy_from_slice(&1u32.to_be_bytes());
        assert!(!store.values.contains_key(&one));
        store.finish();
        // The newest of the evicted (#1 and #2) was last served at 1_002.
        assert_eq!(store.evicted_through, 1_002);
        assert_eq!(served(dir.path())["evicted"], 2);
        assert_eq!(served(dir.path())["evicted_through"], 1_002);
        // Kept across a restart.
        drop(store);
        let again = ServedValues::open(dir.path(), Duration::ZERO).unwrap();
        assert_eq!(again.evicted_through, 1_002);
    }

    #[test]
    fn a_link_at_the_temporary_name_is_not_written_through() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        std::os::unix::fs::symlink(&victim, dir.path().join("served.json.tmp")).unwrap();
        ServedValues::open(dir.path(), Duration::ZERO).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
    }

    #[test]
    fn the_switch_reads_on_only() {
        assert!(enabled_from(Some("on")));
        assert!(enabled_from(Some(" ON ")));
        for value in [None, Some("off"), Some(""), Some("1"), Some("true")] {
            assert!(!enabled_from(value), "{value:?}");
        }
    }
}
