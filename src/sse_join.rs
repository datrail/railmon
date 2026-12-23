//! Joins an SSE reply AgentSight 1.0.36 streams in pieces back into one
//! response (DR-332).
//!
//! From agentsight-capture 1.0.36 (eunomia-bpf/agentsight#258) the HTTP parser
//! binds an uncompressed `text/event-stream` reply on a connection it names to
//! its request's `http_exchange_id` as soon as the reply's headers are read,
//! and then emits it as `response_chunk` events: an empty one at the headers,
//! one per HTTP/1 transfer chunk, Content-Length slice or HTTP/2 DATA frame,
//! the last with `end_stream`. It no longer emits the reply as one
//! `response`. Upstream's own chain joins the pieces in its SSEProcessor,
//! which RailMon leaves out (see `pipeline::start_tap`); without a join here
//! no SSE request would pair.
//!
//! [`SseChunkJoiner`] sits right after the parser. It keeps each exchange's
//! pieces by `http_exchange_id`, never by PID/TID, and when the last one
//! arrives passes on one `response` in the shape the parser gave an SSE reply
//! before 1.0.36: the whole body, dated by the read that completed it, with
//! the last piece's capture provenance, which is cumulative for the reply.
//! Every other event passes through unchanged and in order.
//!
//! An exchange that ends without its last piece keeps the outcome it had on
//! 1.0.35:
//! - its connection closed and the reply's head framed it by neither
//!   Content-Length nor Transfer-Encoding: the reply is passed on, marked
//!   `completion_reason: "closed"`, as the parser used to record it at the
//!   close. The parser takes those headers out of a streamed reply, so
//!   [`ReplyFramingNote`], in front of the parser, reads them from the
//!   reply's own head;
//! - the reply was already past what the parser would buffer (1 MiB of it on
//!   the wire, or [`MAX_READS`] reads): it is passed on cut, with
//!   `body_truncated`. 1.0.35 recorded such an HTTP/1 reply when it passed
//!   that bound, however it ended later. [`ReplyFramingNote`] counts both;
//! - anything else (a close before a Content-Length or chunked reply ended, a
//!   reset, a capture loss, a timeout): its pieces are dropped and the
//!   terminal record passes on, so the pairer forwards the request as
//!   incomplete. A stream that simply ends drops what it holds the same way.
//!
//! Two outcomes differ. An HTTP/2 reply past 1 MiB of body, which 1.0.35 left
//! incomplete, is passed on cut. A reply the probe itself cut inside one read
//! (`truncated`) was recorded as far as it came on 1.0.35, and is dropped
//! here like any other cut reply.
//!
//! Bounded as the parser was: a reply keeps at most [`MAX_BODY_BYTES`] of
//! body, and is passed on cut, with `body_truncated`, when it is longer. At
//! most [`MAX_STREAMS`] replies are held; past that the one that moved least
//! recently is dropped, with any later piece of it, leaving its request to
//! the pairer's pending timeout.

use crate::http1_guard::{connection_key, event_bytes, hex_decode, MAX_BODY_BYTES, MAX_STREAMS};
use agentsight_capture::analyzers::Analyzer;
use agentsight_capture::runners::EventStream;
use agentsight_capture::Event;
use futures::StreamExt;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

/// The parser's `message_type` for one piece of a streamed reply.
const CHUNK: &str = "response_chunk";

/// The parser's `completion_reason` for a message it recorded cut.
const CUT: &str = "truncated";

/// The parser's reason for a cut body (`TRUNCATION_BODY_LIMIT` there).
const BODY_LIMIT: &str = "body_limit";

/// The reads the parser buffered of one HTTP/1 message on 1.0.35 before it
/// recorded it cut (`MAX_BUFFERED_FRAGMENTS` there).
const MAX_READS: usize = 4096;

/// What [`ReplyFramingNote`] knows of a connection's latest HTTP/1 reply.
#[derive(Default)]
pub struct Framing {
    /// Its head framed the body by the connection's close: neither
    /// Content-Length nor Transfer-Encoding.
    close_delimited: bool,
    /// Its bytes on the wire so far, head and chunk framing included.
    bytes: usize,
    reads: usize,
    /// When it last moved, in reads noted, for dropping the stalest.
    moved: u64,
}

impl Framing {
    /// 1.0.35's parser had recorded the reply, cut, by now.
    fn past_the_buffer(&self) -> bool {
        self.bytes > MAX_BODY_BYTES || self.reads >= MAX_READS
    }
}

/// The named connections' latest replies, keyed as [`connection_key`] keys
/// them.
pub type ReplyFraming = Arc<Mutex<HashMap<(u32, u64), Framing>>>;

/// In front of the parser: notes, for each named connection, whether the
/// reply head it read last is close-delimited and how much of that reply has
/// been read, for [`SseChunkJoiner`]. A head it can't read whole in one read
/// is noted as not close-delimited, so such a reply cut by a close is dropped
/// rather than passed on as whole.
#[derive(Default)]
pub struct ReplyFramingNote {
    framing: ReplyFraming,
    reads: u64,
}

impl ReplyFramingNote {
    pub fn new(framing: ReplyFraming) -> Self {
        Self { framing, reads: 0 }
    }

    fn observe(&mut self, event: &Event) {
        if event.source != "ssl" {
            return;
        }
        let Some(connection) = connection_key(event) else {
            return;
        };
        let function = event
            .data
            .get("function")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_uppercase();
        if !(function.contains("READ") || function.contains("RECV")) {
            return;
        }
        let Some(text) = event.data.get("data").and_then(Value::as_str) else {
            return;
        };
        let bytes = event_bytes(event, text);
        let key = (event.pid, connection);
        self.reads += 1;
        let mut noted = self.framing.lock().expect("reply framing");
        if bytes.starts_with(b"HTTP/1.") {
            if noted.len() >= MAX_STREAMS && !noted.contains_key(&key) {
                // Most entries are connections long gone.
                let stalest = noted.iter().min_by_key(|(_, f)| f.moved).map(|(k, _)| *k);
                if let Some(stalest) = stalest {
                    noted.remove(&stalest);
                }
            }
            noted.insert(
                key,
                Framing {
                    close_delimited: close_delimited_head(&bytes),
                    ..Framing::default()
                },
            );
        }
        if let Some(framing) = noted.get_mut(&key) {
            framing.bytes += bytes.len();
            framing.reads += 1;
            framing.moved = self.reads;
        }
    }
}

/// The final response head in `bytes` is whole and has neither
/// Content-Length nor Transfer-Encoding. An interim (1xx) head before it in
/// the same read is passed over, as the parser passes it on its own; a
/// 204 or 304, which has no body, is not close-delimited.
fn close_delimited_head(mut bytes: &[u8]) -> bool {
    loop {
        let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
            return false;
        };
        let head = String::from_utf8_lossy(&bytes[..end]);
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| line.split(' ').nth(1))
            .and_then(|code| code.parse::<u16>().ok());
        match status {
            Some(100..=199) => bytes = &bytes[end + 4..],
            Some(204 | 304) | None => return false,
            Some(_) => {
                return !lines.any(|line| {
                    line.split_once(':').is_some_and(|(name, _)| {
                        let name = name.trim();
                        name.eq_ignore_ascii_case("content-length")
                            || name.eq_ignore_ascii_case("transfer-encoding")
                    })
                })
            }
        }
    }
}

#[async_trait::async_trait]
impl Analyzer for ReplyFramingNote {
    async fn process(
        &mut self,
        stream: EventStream,
    ) -> std::result::Result<EventStream, Box<dyn std::error::Error + Send + Sync>> {
        let mut note = std::mem::take(self);
        Ok(Box::pin(stream.map(move |event| {
            note.observe(&event);
            event
        })))
    }
}

struct Reply {
    /// The latest piece; its fields (provenance included) and its timestamp
    /// make the response.
    last: Event,
    body: Vec<u8>,
    /// Body bytes past [`MAX_BODY_BYTES`], counted but not kept.
    dropped: usize,
    /// When it last moved, in pieces seen, for dropping the stalest past
    /// [`MAX_STREAMS`].
    moved: u64,
}

#[derive(Default)]
pub struct SseChunkJoiner {
    replies: HashMap<String, Reply>,
    pieces: u64,
    framing: ReplyFraming,
    /// Exchanges dropped past [`MAX_STREAMS`], whose later pieces are
    /// dropped too rather than joined into a reply missing its start.
    retired: HashSet<String>,
    retired_order: VecDeque<String>,
}

impl SseChunkJoiner {
    pub fn new(framing: ReplyFraming) -> Self {
        Self {
            framing,
            ..Self::default()
        }
    }

    fn observe(&mut self, event: Event) -> Vec<Event> {
        let data = &event.data;
        let message_type = data.get("message_type").and_then(Value::as_str);
        let exchange = data
            .get("http_exchange_id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .map(str::to_string);

        if message_type == Some(CHUNK) {
            // A piece with no exchange can't be joined with anything; the
            // parser emits none, and passing it on unchanged pairs nothing.
            let Some(id) = exchange else {
                return vec![event];
            };
            let ended = data.get("end_stream").and_then(Value::as_bool) == Some(true);
            if self.retired.contains(&id) {
                if ended {
                    self.retired.remove(&id);
                }
                return Vec::new();
            }
            let payload = piece_bytes(data);
            self.pieces += 1;
            let mut reply = match self.replies.remove(&id) {
                Some(mut reply) => {
                    reply.last = event;
                    reply
                }
                None => Reply {
                    last: event,
                    body: Vec::new(),
                    dropped: 0,
                    moved: 0,
                },
            };
            reply.moved = self.pieces;
            let room = MAX_BODY_BYTES.saturating_sub(reply.body.len());
            let kept = payload.len().min(room);
            reply.body.extend_from_slice(&payload[..kept]);
            reply.dropped += payload.len() - kept;
            if ended {
                return vec![joined(reply, None)];
            }
            self.replies.insert(id, reply);
            self.evict();
            return Vec::new();
        }

        // The parser ended this exchange without its last piece.
        if message_type.is_none() && event.source == "http_correlation" {
            if let Some(id) = exchange {
                self.retired.remove(&id);
                if let Some(reply) = self.replies.remove(&id) {
                    let http1 = data.get("correlation_method").and_then(Value::as_str)
                        == Some("h1_connection_fifo");
                    let closed =
                        data.get("completion_reason").and_then(Value::as_str) == Some("closed");
                    let framing = connection_key(&reply.last)
                        .filter(|_| http1)
                        .and_then(|connection| {
                            self.framing
                                .lock()
                                .expect("reply framing")
                                .remove(&(reply.last.pid, connection))
                        })
                        .unwrap_or_default();
                    // Over HTTP/2 only the body kept here is bounded.
                    if reply.dropped > 0 || framing.past_the_buffer() {
                        return vec![joined(reply, Some(CUT)), event];
                    }
                    if closed && framing.close_delimited {
                        // The response goes first and takes the request;
                        // the terminal record after it then finds none.
                        // Dated by the close, as the parser dated it.
                        let mut response = joined(reply, Some("closed"));
                        response.timestamp = event.timestamp;
                        return vec![response, event];
                    }
                }
            }
        }
        vec![event]
    }

    fn evict(&mut self) {
        while self.replies.len() > MAX_STREAMS {
            let Some(stalest) = self
                .replies
                .iter()
                .min_by_key(|(_, reply)| reply.moved)
                .map(|(id, _)| id.clone())
            else {
                return;
            };
            self.replies.remove(&stalest);
            log::warn!(
                "more than {MAX_STREAMS} streamed replies in flight; the one that moved least \
                 recently ({stalest}) is dropped"
            );
            if self.retired_order.len() >= MAX_STREAMS {
                if let Some(old) = self.retired_order.pop_front() {
                    self.retired.remove(&old);
                }
            }
            self.retired.insert(stalest.clone());
            self.retired_order.push_back(stalest);
        }
    }
}

/// A piece's body bytes: from `body_hex`, so a UTF-8 character split between
/// two pieces is whole again in the joined body, else the `body` text.
fn piece_bytes(data: &Value) -> Vec<u8> {
    data.get("body_hex")
        .and_then(Value::as_str)
        .and_then(hex_decode)
        .or_else(|| {
            data.get("body")
                .and_then(Value::as_str)
                .map(|text| text.as_bytes().to_vec())
        })
        .unwrap_or_default()
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// The reply as one `response`, as the parser built a whole message: the
/// body and the sizes it derives from it, everything else from the last
/// piece.
fn joined(reply: Reply, reason: Option<&str>) -> Event {
    let Reply {
        mut last,
        body,
        dropped,
        ..
    } = reply;
    let last_piece = piece_bytes(&last.data).len();
    if let Some(obj) = last.data.as_object_mut() {
        let http1 =
            obj.get("correlation_method").and_then(Value::as_str) == Some("h1_connection_fifo");
        let text = (!body.is_empty()).then(|| String::from_utf8_lossy(&body).into_owned());
        let body_len = text.as_ref().map_or(0, String::len);
        let header_sizes = |obj: &serde_json::Map<String, Value>, per_line: usize| {
            obj.get("headers")
                .and_then(Value::as_object)
                .map_or(0, |headers| {
                    headers
                        .iter()
                        .map(|(k, v)| k.len() + v.as_str().map_or(0, str::len) + per_line)
                        .sum::<usize>()
                })
        };
        if http1 {
            // The parser read `content_length` from a Content-Length header,
            // which a reply that ended on its last chunk or at its close did
            // not have. It also took that header out of a streamed reply's
            // headers: one framed by it gets it back, as a whole message kept
            // it there.
            let framed_by_length = reason.is_none() && last_piece > 0;
            if framed_by_length && dropped == 0 {
                if let Some(headers) = obj.get_mut("headers").and_then(Value::as_object_mut) {
                    headers.insert("content-length".into(), json!(body.len().to_string()));
                }
            }
            obj.insert(
                "content_length".into(),
                if framed_by_length && !body.is_empty() {
                    json!(body.len())
                } else {
                    Value::Null
                },
            );
            // As the parser counts an HTTP/1 message: start line, headers,
            // body, the blank line.
            let first_line = obj
                .get("first_line")
                .and_then(Value::as_str)
                .map_or(0, str::len);
            let size = first_line + header_sizes(obj, 4) + body_len + 4;
            obj.insert("total_size".into(), json!(size));
            obj.insert("body".into(), json!(text.unwrap_or_default()));
            obj.insert("body_hex".into(), json!(hex_encode(&body)));
        } else {
            // As the parser builds an HTTP/2 response: headers and body only,
            // and no body at all when it is empty.
            obj.insert(
                "content_length".into(),
                json!(text.as_ref().map(String::len)),
            );
            let size = header_sizes(obj, 0) + body.len();
            obj.insert("total_size".into(), json!(size));
            obj.insert(
                "body_hex".into(),
                json!((!body.is_empty()).then(|| hex_encode(&body))),
            );
            obj.insert("body".into(), json!(text));
        }
        obj.insert("message_type".into(), json!("response"));
        obj.insert("has_body".into(), json!(!body.is_empty()));
        obj.insert("end_stream".into(), json!(true));
        obj.remove("capture_metadata_scope");
        if dropped > 0 || reason == Some(CUT) {
            obj.insert("body_truncated".into(), json!(true));
            obj.insert("body_truncation_reason".into(), json!(BODY_LIMIT));
            obj.insert("body_captured_bytes".into(), json!(body.len()));
            obj.insert("completion_reason".into(), json!(CUT));
        } else {
            obj.insert("completion_reason".into(), json!(reason.unwrap_or("done")));
        }
    }
    last
}

#[async_trait::async_trait]
impl Analyzer for SseChunkJoiner {
    async fn process(
        &mut self,
        stream: EventStream,
    ) -> std::result::Result<EventStream, Box<dyn std::error::Error + Send + Sync>> {
        let mut joiner = std::mem::take(self);
        Ok(Box::pin(stream.flat_map(move |event| {
            futures::stream::iter(joiner.observe(event))
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn piece(ts: u64, exchange: &str, payload: &[u8], ended: bool) -> Event {
        Event::new_with_timestamp(
            ts,
            "http_parser".into(),
            7,
            "node".into(),
            json!({
                "message_type": CHUNK,
                "http_exchange_id": exchange,
                "connection_id": "conn-1",
                "correlation_method": "h1_connection_fifo",
                "transport_handle": "0xa",
                "process_start_ns": 12345,
                "tls_library": "openssl",
                "first_line": "HTTP/1.1 200 OK",
                "status_code": 200,
                "headers": {"content-type": "text/event-stream"},
                "body": String::from_utf8_lossy(payload),
                "body_hex": hex_encode(payload),
                "end_stream": ended,
                "completion_reason": ended.then_some("done"),
                "capture_fragment_count": ts,
                "capture_metadata_scope": "http_message",
            }),
        )
    }

    fn terminal(ts: u64, exchange: Option<&str>, reason: &str) -> Event {
        let mut data = json!({
            "connection_id": "conn-1",
            "correlation_method": "h1_connection_fifo",
            "completion_reason": reason,
        });
        match exchange {
            Some(id) => data["http_exchange_id"] = json!(id),
            None => {
                data["direction"] = json!("response");
                data["termination_reason"] = json!("closed");
            }
        }
        Event::new_with_timestamp(ts, "http_correlation".into(), 7, "node".into(), data)
    }

    fn other(ts: u64) -> Event {
        Event::new_with_timestamp(ts, "ssl".into(), 7, "node".into(), json!({"data": "x"}))
    }

    fn run(events: Vec<Event>) -> Vec<Event> {
        run_noting(&[], events)
    }

    /// The reply heads `heads` read on the pieces' connection go through
    /// the note first.
    fn run_noting(heads: &[&[u8]], events: Vec<Event>) -> Vec<Event> {
        let set = ReplyFraming::default();
        let mut note = ReplyFramingNote::new(set.clone());
        for head in heads {
            note.observe(&read(head));
        }
        let mut joiner = SseChunkJoiner::new(set);
        events.into_iter().flat_map(|e| joiner.observe(e)).collect()
    }

    fn read(bytes: &[u8]) -> Event {
        let text: String = bytes.iter().map(|&b| b as char).collect();
        Event::new_with_timestamp(
            1,
            "ssl".into(),
            7,
            "node".into(),
            json!({"function": "READ/RECV", "data": text, "transport_handle": "0xa",
                   "process_start_ns": 12345, "tls_library": "openssl"}),
        )
    }

    #[test]
    fn the_pieces_of_a_reply_become_one_response_where_it_ends() {
        let text = "data: caf\u{e9}\n\n".as_bytes();
        // The é is split between two pieces.
        let split = text.len() - 3;
        let out = run(vec![
            piece(10, "ex-1", b"", false),
            other(11),
            piece(12, "ex-1", &text[..split], false),
            piece(13, "ex-1", &text[split..], false),
            other(14),
            piece(15, "ex-1", b"", true),
        ]);
        assert_eq!(out.len(), 3, "{out:?}");
        assert_eq!((out[0].timestamp, out[1].timestamp), (11, 14));
        let response = &out[2];
        assert_eq!(response.timestamp, 15, "dated by the read that ended it");
        assert_eq!(response.data["message_type"], "response");
        assert_eq!(response.data["body"], "data: caf\u{e9}\n\n");
        assert_eq!(response.data["body_hex"], hex_encode(text));
        assert_eq!(response.data["has_body"], true);
        // Ended on an empty last chunk: no Content-Length.
        assert_eq!(response.data["content_length"], Value::Null);
        assert_eq!(
            response.data["total_size"],
            "HTTP/1.1 200 OK".len()
                + "content-type".len()
                + "text/event-stream".len()
                + 4
                + text.len()
                + 4
        );
        assert_eq!(response.data["completion_reason"], "done");
        assert_eq!(
            response.data["capture_fragment_count"], 15,
            "the last, cumulative provenance"
        );
        assert!(response.data.get("capture_metadata_scope").is_none());
    }

    #[test]
    fn replies_are_kept_apart_by_exchange_not_by_thread() {
        let out = run(vec![
            piece(1, "ex-1", b"", false),
            piece(2, "ex-2", b"", false),
            piece(3, "ex-1", b"one", false),
            piece(4, "ex-2", b"two", true),
            piece(5, "ex-1", b"", true),
        ]);
        let bodies: Vec<(&str, &str)> = out
            .iter()
            .map(|e| {
                (
                    e.data["http_exchange_id"].as_str().unwrap(),
                    e.data["body"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(bodies, vec![("ex-2", "two"), ("ex-1", "one")]);
        // Ended on data: a Content-Length reply, which says so again.
        assert_eq!(out[0].data["content_length"], 3);
        assert_eq!(out[0].data["headers"]["content-length"], "3");
        assert!(out[1].data["headers"].get("content-length").is_none());
    }

    #[test]
    fn an_exchange_ended_without_its_last_piece_drops_its_pieces() {
        for reason in ["capture_loss", "reset", "timeout", "truncated"] {
            let out = run(vec![
                piece(1, "ex-1", b"", false),
                piece(2, "ex-1", b"data: a\n\n", false),
                terminal(3, Some("ex-1"), reason),
            ]);
            assert_eq!(out.len(), 1, "{reason}: {out:?}");
            assert_eq!(out[0].source, "http_correlation");
        }
    }

    #[test]
    fn a_close_ends_a_close_delimited_reply_and_cuts_any_other() {
        let pieces = || {
            vec![
                piece(1, "ex-1", b"", false),
                piece(2, "ex-1", b"data: a\n\n", false),
                terminal(9, Some("ex-1"), "closed"),
            ]
        };
        let close_delimited: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n";
        let out = run_noting(&[close_delimited], pieces());
        assert_eq!(out.len(), 2, "{out:?}");
        assert_eq!(out[0].data["message_type"], "response");
        assert_eq!(out[0].data["completion_reason"], "closed");
        assert_eq!(out[0].data["content_length"], Value::Null);
        assert_eq!(out[0].timestamp, 9);
        assert_eq!(out[1].source, "http_correlation");

        let length: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
            Content-Length: 900\r\n\r\ndata: a";
        let chunked: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let split: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n";
        for heads in [
            &[][..],
            &[length][..],
            &[chunked][..],
            &[split][..],
            &[close_delimited, length][..],
        ] {
            let out = run_noting(heads, pieces());
            assert!(
                out.iter().all(|e| e.data.get("message_type").is_none()),
                "{heads:?}: {out:?}"
            );
        }
    }

    #[test]
    fn a_head_is_read_past_an_interim_reply() {
        assert!(close_delimited_head(b"HTTP/1.1 200 OK\r\nA: b\r\n\r\ndata"));
        assert!(!close_delimited_head(
            b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\n"
        ));
        assert!(!close_delimited_head(b"HTTP/1.1 200 OK\r\nA: b\r\n"));
        assert!(!close_delimited_head(b"HTTP/1.1 204 No Content\r\n\r\n"));
        assert!(!close_delimited_head(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 900\r\n\r\n"
        ));
        assert!(close_delimited_head(
            b"HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"
        ));
        assert!(!close_delimited_head(b"HTTP/1.1 100 Continue\r\n\r\n"));
    }

    #[test]
    fn an_http2_reply_closed_mid_stream_is_dropped_and_a_whole_one_keeps_its_length() {
        let h2 = |mut e: Event| {
            e.data["correlation_method"] = json!("h2_stream");
            e
        };
        let out = run(vec![
            h2(piece(1, "ex-1", b"", false)),
            h2(piece(2, "ex-1", b"data: a\n\n", false)),
            h2(terminal(3, Some("ex-1"), "closed")),
        ]);
        assert_eq!(out.len(), 1, "{out:?}");
        let out = run(vec![
            h2(piece(1, "ex-1", b"data: a\n\n", false)),
            h2(piece(2, "ex-1", b"", true)),
        ]);
        assert_eq!(out[0].data["content_length"], 9);
        // Sized as the parser sizes an HTTP/2 message: headers and body.
        assert_eq!(
            out[0].data["total_size"],
            "content-type".len() + "text/event-stream".len() + 9
        );
        assert!(out[0].data["headers"].get("content-length").is_none());
        let out = run(vec![h2(piece(1, "ex-1", b"", true))]);
        assert_eq!(out[0].data["body"], Value::Null);
        assert_eq!(out[0].data["content_length"], Value::Null);
        assert_eq!(out[0].data["has_body"], false);
    }

    #[test]
    fn a_reply_past_the_bound_is_passed_on_cut() {
        let big = vec![b'a'; MAX_BODY_BYTES];
        let out = run(vec![
            piece(1, "ex-1", &big, false),
            piece(2, "ex-1", b"more", false),
            piece(3, "ex-1", b"", true),
        ]);
        let response = &out[0];
        assert_eq!(
            response.data["body"].as_str().unwrap().len(),
            MAX_BODY_BYTES
        );
        assert_eq!(response.data["body_truncated"], true);
        assert_eq!(response.data["body_truncation_reason"], BODY_LIMIT);
        assert_eq!(response.data["body_captured_bytes"], MAX_BODY_BYTES);
        assert_eq!(response.data["completion_reason"], "truncated");
    }

    /// Counted on the wire: neither reply's own body reaches the bound.
    #[test]
    fn a_reply_past_the_parsers_buffer_is_passed_on_cut_however_it_ended() {
        let head: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let big = vec![b'a'; MAX_BODY_BYTES];
        let mut many: Vec<&[u8]> = vec![b"x"; MAX_READS];
        many[0] = head;
        for (reads, reason) in [(vec![head, &big[..]], "closed"), (many, "connection_reset")] {
            let out = run_noting(
                &reads,
                vec![
                    piece(1, "ex-1", b"data: a\n\n", false),
                    terminal(2, Some("ex-1"), reason),
                ],
            );
            assert_eq!(out.len(), 2, "{out:?}");
            assert_eq!(out[0].data["message_type"], "response");
            assert_eq!(out[0].data["body"], "data: a\n\n");
            assert_eq!(out[0].data["body_truncated"], true);
            assert_eq!(out[0].data["completion_reason"], CUT);
            assert_eq!(out[0].data["content_length"], Value::Null);
        }
    }

    /// The count starts again at each reply's head.
    #[test]
    fn a_short_reply_after_a_long_one_on_its_connection_is_still_dropped() {
        let head: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let big = vec![b'a'; MAX_BODY_BYTES];
        let out = run_noting(
            &[head, &big, head],
            vec![
                piece(1, "ex-2", b"data: a\n\n", false),
                terminal(2, Some("ex-2"), "closed"),
            ],
        );
        assert_eq!(out.len(), 1, "{out:?}");
    }

    #[test]
    fn past_the_bound_on_replies_the_stalest_is_dropped_with_its_later_pieces() {
        let mut joiner = SseChunkJoiner::new(ReplyFraming::default());
        for i in 0..MAX_STREAMS {
            assert!(joiner
                .observe(piece(i as u64, &format!("ex-{i}"), b"", false))
                .is_empty());
        }
        // ex-0 moves again, so ex-1 is now the stalest.
        assert!(joiner.observe(piece(0, "ex-0", b"a", false)).is_empty());
        assert!(joiner.observe(piece(0, "ex-new", b"", false)).is_empty());
        assert_eq!(joiner.replies.len(), MAX_STREAMS);
        assert!(joiner.replies.contains_key("ex-0"));
        assert!(!joiner.replies.contains_key("ex-1"));
        // Its later pieces are dropped, not joined into a reply without its start.
        assert!(joiner.observe(piece(0, "ex-1", b"tail", false)).is_empty());
        assert!(joiner.observe(piece(0, "ex-1", b"", true)).is_empty());
        assert!(!joiner.retired.contains("ex-1"));
    }
}
