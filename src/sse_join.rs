//! Joins an SSE reply AgentSight 1.0.36 streams in pieces back into one
//! response (DR-332).
//!
//! From agentsight-capture 1.0.36 (eunomia-bpf/agentsight#258) the HTTP parser
//! binds an uncompressed `text/event-stream` reply on a connection it names to
//! its request's `http_exchange_id` as soon as the reply's headers are read,
//! and then emits it as `response_chunk` events: an empty one at the headers,
//! one per HTTP/1 transfer chunk or HTTP/2 DATA frame, the last with
//! `end_stream`. It no longer emits the reply as one `response`. Upstream's
//! own chain joins the pieces in its SSEProcessor, which RailMon leaves out
//! (see `pipeline::start_tap`); without a join here no SSE request would pair.
//!
//! [`SseChunkJoiner`] sits right after the parser. It keeps each exchange's
//! pieces by `http_exchange_id`, never by PID/TID, and when the last one
//! arrives passes on one `response` in the shape the parser gave an SSE reply
//! before 1.0.36: the whole body, dated by the read that completed it, with
//! the last piece's capture provenance, which is cumulative for the reply. Every other event passes through unchanged and in order.
//!
//! An exchange that ends without its last piece keeps the outcome it had on
//! 1.0.35:
//! - its connection closed, the reply was close-delimited and nothing was
//!   left mid-message: the reply is passed on, marked `completion_reason:
//!   "closed"`, as the parser used to record it at the close;
//! - anything else (a close inside a chunk, a reset, a capture loss, a
//!   timeout): its pieces are dropped and the terminal record passes on, so
//!   the pairer forwards the request as incomplete. A stream that simply ends
//!   drops what it holds the same way.
//!
//! Bounded as the parser was: a reply keeps at most [`MAX_BODY_BYTES`] of
//! body, and is passed on cut, with `body_truncated`, as a longer one was;
//! at most [`MAX_STREAMS`] replies are held, and past that the oldest is
//! dropped, leaving its request to the pairer's pending timeout.

use crate::http1_guard::{hex_decode, MAX_BODY_BYTES, MAX_STREAMS};
use agentsight_capture::analyzers::Analyzer;
use agentsight_capture::runners::EventStream;
use agentsight_capture::Event;
use futures::StreamExt;
use serde_json::{json, Value};
use std::collections::HashMap;

/// The parser's `message_type` for one piece of a streamed reply.
const CHUNK: &str = "response_chunk";

/// The parser's reason for a cut body (`TRUNCATION_BODY_LIMIT` there).
const BODY_LIMIT: &str = "body_limit";

struct Reply {
    /// The latest piece; its fields (provenance included) and its timestamp
    /// make the response.
    last: Event,
    body: Vec<u8>,
    /// Body bytes past [`MAX_BODY_BYTES`], counted but not kept.
    dropped: usize,
    /// The parser left bytes of this reply's connection unparsed at its end,
    /// so the reply stopped inside a message.
    cut: bool,
    /// Order of arrival, for dropping the oldest past [`MAX_STREAMS`].
    seq: u64,
}

#[derive(Default)]
pub struct SseChunkJoiner {
    replies: HashMap<String, Reply>,
    next_seq: u64,
}

impl SseChunkJoiner {
    pub fn new() -> Self {
        Self::default()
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
            let payload = piece_bytes(data);
            let mut reply = match self.replies.remove(&id) {
                Some(mut reply) => {
                    reply.last = event;
                    reply
                }
                None => {
                    self.next_seq += 1;
                    Reply {
                        last: event,
                        body: Vec::new(),
                        dropped: 0,
                        cut: false,
                        seq: self.next_seq,
                    }
                }
            };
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

        if message_type.is_none() && event.source == "http_correlation" {
            match exchange {
                // The parser ended this exchange without its last piece.
                Some(id) => {
                    if let Some(reply) = self.replies.remove(&id) {
                        let reason = data.get("completion_reason").and_then(Value::as_str);
                        let http1 = data.get("correlation_method").and_then(Value::as_str)
                            == Some("h1_connection_fifo");
                        if reason == Some("closed") && http1 && !reply.cut {
                            // The response goes first and takes the request;
                            // the terminal record after it then finds none.
                            // Dated by the close, as the parser dated it.
                            let mut response = joined(reply, Some("closed"));
                            response.timestamp = event.timestamp;
                            return vec![response, event];
                        }
                    }
                }
                // Bytes the parser held for a connection it is ending: a
                // reply of that connection stopped inside a message.
                None => {
                    if data.get("direction").and_then(Value::as_str) == Some("response") {
                        if let Some(connection) = data.get("connection_id").and_then(Value::as_str)
                        {
                            for reply in self.replies.values_mut() {
                                if reply.last.data.get("connection_id").and_then(Value::as_str)
                                    == Some(connection)
                                {
                                    reply.cut = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        vec![event]
    }

    fn evict(&mut self) {
        while self.replies.len() > MAX_STREAMS {
            let Some(oldest) = self
                .replies
                .iter()
                .min_by_key(|(_, reply)| reply.seq)
                .map(|(id, _)| id.clone())
            else {
                return;
            };
            self.replies.remove(&oldest);
            log::warn!(
                "more than {MAX_STREAMS} streamed replies in flight; the oldest ({oldest}) is dropped"
            );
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
        // The parser read `content_length` from a Content-Length header, which
        // an HTTP/1 reply that ended on its last chunk or at its close did
        // not have; an HTTP/2 reply's is its body's length. It also took the
        // header out of a streamed reply's headers: one framed by it gets it
        // back, as a whole message kept it there.
        let http1 =
            obj.get("correlation_method").and_then(Value::as_str) == Some("h1_connection_fifo");
        let framed_by_length = !http1 || (reason.is_none() && last_piece > 0);
        if http1 && framed_by_length && dropped == 0 {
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
        let head = obj
            .get("first_line")
            .and_then(Value::as_str)
            .map_or(0, str::len)
            + obj
                .get("headers")
                .and_then(Value::as_object)
                .map_or(0, |headers| {
                    headers
                        .iter()
                        .map(|(k, v)| k.len() + v.as_str().map_or(0, str::len) + 4)
                        .sum()
                });
        let text = String::from_utf8_lossy(&body).into_owned();
        obj.insert("message_type".into(), json!("response"));
        obj.insert("has_body".into(), json!(!body.is_empty()));
        // As the parser counts a message: start line, headers, body, the
        // blank line.
        obj.insert("total_size".into(), json!(head + text.len() + 4));
        obj.insert("body_hex".into(), json!(hex_encode(&body)));
        obj.insert("body".into(), json!(text));
        obj.insert("end_stream".into(), json!(true));
        obj.remove("capture_metadata_scope");
        if dropped > 0 {
            obj.insert("body_truncated".into(), json!(true));
            obj.insert("body_truncation_reason".into(), json!(BODY_LIMIT));
            obj.insert("body_captured_bytes".into(), json!(body.len()));
            obj.insert("completion_reason".into(), json!("truncated"));
        } else if let Some(reason) = reason {
            obj.insert("completion_reason".into(), json!(reason));
        } else {
            obj.insert("completion_reason".into(), json!("done"));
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
        let mut joiner = SseChunkJoiner::new();
        events.into_iter().flat_map(|e| joiner.observe(e)).collect()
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
    fn a_close_after_a_whole_reply_records_it_and_a_cut_one_drops_it() {
        let out = run(vec![
            piece(1, "ex-1", b"", false),
            piece(2, "ex-1", b"data: a\n\n", false),
            terminal(9, Some("ex-1"), "closed"),
        ]);
        assert_eq!(out.len(), 2, "{out:?}");
        assert_eq!(out[0].data["message_type"], "response");
        assert_eq!(out[0].data["completion_reason"], "closed");
        assert_eq!(out[0].data["content_length"], Value::Null);
        assert_eq!(out[0].timestamp, 9);
        assert_eq!(out[1].source, "http_correlation");

        let out = run(vec![
            piece(1, "ex-1", b"", false),
            piece(2, "ex-1", b"data: a\n\n", false),
            terminal(9, None, "partial"),
            terminal(9, Some("ex-1"), "closed"),
        ]);
        assert!(
            out.iter().all(|e| e.data.get("message_type").is_none()),
            "{out:?}"
        );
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

    #[test]
    fn past_the_bound_on_replies_the_oldest_is_dropped() {
        let mut joiner = SseChunkJoiner::new();
        for i in 0..=MAX_STREAMS {
            assert!(joiner
                .observe(piece(i as u64, &format!("ex-{i}"), b"", false))
                .is_empty());
        }
        assert_eq!(joiner.replies.len(), MAX_STREAMS);
        assert!(!joiner.replies.contains_key("ex-0"));
        assert!(joiner.observe(piece(0, "ex-0", b"late", true))[0].data["body"] == "late");
    }
}
