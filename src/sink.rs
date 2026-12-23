//! Where interactions go: a JSONL file, a webhook, or both.
//!
//! The webhook batches, because one HTTP POST per captured interaction turns a
//! busy agent into a self-inflicted load test. A batch leaves when it is full
//! or when the flush interval expires, so a quiet agent's last few interactions
//! are not stranded in a buffer waiting for traffic that never comes.
//!
//! Two readers stay on the host and take each interaction as captured: the
//! destinations summary and the served values. The file and the webhook are
//! the ways out of the host, and with the sanitizer's record step on they get
//! the interaction as that step leaves it (`sanitize::TextSanitizer`). An
//! interaction the step fails on reaches neither, and nothing after it does:
//! `emit` returns the failure, and the capture ends on it as on a write
//! error, with what was already buffered for the webhook still sent.

use crate::auth::{Credential, RailDashToken};
use crate::heartbeat::Heartbeat;
use crate::observed::ObservedSummary;
use crate::sanitize::TextSanitizer;
use crate::served::ServedValues;
use anyhow::{Context, Result};
use serde_json::Value;
use std::borrow::Cow;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

// RailDash accepts 16 MiB per request.  Count the JSON after escaping rather
// than the captured body size: one control byte can become six wire bytes.
// Rail Center also benefits from avoiding an unexpectedly huge batch.
const MAX_WEBHOOK_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const MAX_WEBHOOK_STRUCTURE_TOKENS: usize = 2_200_000;
const MAX_WEBHOOK_ITEMS: usize = 1_000;
const WEBHOOK_FLUSH_DEADLINE: Duration = Duration::from_secs(10);

pub struct Sink {
    file: Option<std::fs::File>,
    webhook: Option<Webhook>,
    heartbeat: Option<Heartbeat>,
    /// The destinations summary `railmon scan` reads (DR-296).
    observed: Option<ObservedSummary>,
    /// Keyed digests of served values for `railmon files` (DR-337).
    served: Option<ServedValues>,
    /// The sanitizer's record step (DR-352), where it is on.
    text_sanitizer: Option<TextSanitizer>,
    /// Set once the record step has failed on an interaction. The capture
    /// ended there, and no interaction is delivered after it.
    step_failed: bool,
    written: u64,
    /// Batch metadata Rail Center requires on the envelope.
    session_id: String,
    capture_start: String,
}

struct Webhook {
    url: String,
    client: reqwest::Client,
    batch: Vec<Value>,
    batch_size: usize,
    flush_interval: Duration,
    last_flush: Instant,
    failures: u64,
    credential: Credential,
    raildash_token: Option<RailDashToken>,
}

impl Sink {
    pub fn new(
        output: Option<&Path>,
        webhook: Option<&str>,
        batch_size: usize,
        flush_interval: Duration,
        session_id: &str,
        capture_start: &str,
    ) -> Result<Self> {
        let file = match output {
            Some(path) => {
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent)
                        .with_context(|| format!("creating {}", parent.display()))?;
                }
                Some(
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)
                        .with_context(|| format!("opening {}", path.display()))?,
                )
            }
            None => None,
        };

        Ok(Self {
            file,
            webhook: webhook.map(|url| Webhook {
                url: url.to_string(),
                // Bounded on purpose. flush() is awaited from inside the
                // capture loop, so an unbounded POST to a hung receiver stalls
                // event reads, the flush timer and shutdown signals, and the
                // probe's stdout pipe then backs up behind it. The Python bounded this
                // at 10s; matching that.
                //
                // Redirects are not followed: reqwest keeps `Authorization`
                // across a same-host redirect even when it downgrades https to
                // http. A 3xx is a failed delivery like any other status.
                client: reqwest::Client::builder()
                    .timeout(Duration::from_secs(10))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .unwrap_or_default(),
                batch: Vec::with_capacity(batch_size.max(1)),
                batch_size: batch_size.max(1),
                flush_interval,
                last_flush: Instant::now(),
                failures: 0,
                credential: Credential::None,
                raildash_token: None,
            }),
            heartbeat: None,
            observed: None,
            served: None,
            text_sanitizer: None,
            step_failed: false,
            written: 0,
            session_id: session_id.to_string(),
            capture_start: capture_start.to_string(),
        })
    }

    /// Counts every interaction emitted into `summary` as well.
    pub fn with_observed(mut self, summary: ObservedSummary) -> Self {
        self.observed = Some(summary);
        self
    }

    /// Notes every interaction emitted into `served` as well.
    pub fn with_served(mut self, served: ServedValues) -> Self {
        self.served = Some(served);
        self
    }

    /// Passes every interaction emitted through the sanitizer's record step
    /// before it is written to the file or sent to the webhook.
    pub fn with_text_sanitizer(mut self, sanitizer: TextSanitizer) -> Self {
        self.text_sanitizer = Some(sanitizer);
        self
    }

    /// The credential every webhook batch presents (`RAIL_AUTH_MODE`). Without
    /// a webhook there is nothing to present it to.
    pub fn with_credential(mut self, credential: Credential) -> Self {
        if let Some(hook) = self.webhook.as_mut() {
            hook.credential = credential;
        }
        self
    }

    /// RailDash's local write token (DR-184): every webhook batch carries it
    /// in `X-RailDash-Token`, and a heartbeat goes to the webhook's receiver
    /// every `heartbeat_interval` while a tap is attached. `None` changes
    /// nothing; so does a sink without a webhook.
    pub fn with_raildash_token(
        mut self,
        token: Option<RailDashToken>,
        heartbeat_interval: Duration,
    ) -> Result<Self> {
        if let (Some(hook), Some(token)) = (self.webhook.as_mut(), token) {
            self.heartbeat = Some(Heartbeat::new(
                &hook.url,
                hook.client.clone(),
                token.clone(),
                heartbeat_interval,
            )?);
            hook.raildash_token = Some(token);
        }
        Ok(self)
    }

    /// How often the capture loop should call `heartbeat`, `None` when it
    /// should not.
    pub fn heartbeat_interval(&self) -> Option<Duration> {
        self.heartbeat.as_ref().map(Heartbeat::interval)
    }

    /// One heartbeat for `taps_attached` taps; nothing with no tap attached
    /// or no token. It presents the webhook's `RAIL_AUTH_MODE` credential,
    /// produced here within the webhook's deadline; one that can't be
    /// produced skips the heartbeat rather than sending it without (RM-F2).
    /// The POST itself runs off the capture loop.
    pub async fn heartbeat(&mut self, taps_attached: usize) {
        let (Some(heartbeat), Some(hook)) = (self.heartbeat.as_mut(), self.webhook.as_mut()) else {
            return;
        };
        if !heartbeat.due(taps_attached) {
            return;
        }
        let authorization =
            match tokio::time::timeout(WEBHOOK_FLUSH_DEADLINE, hook.credential.authorization())
                .await
            {
                Ok(Ok(authorization)) => authorization,
                Ok(Err(error)) => {
                    heartbeat.skipped(format!(
                        "RAIL_AUTH_MODE={} could not produce a credential, so it was not sent \
                         without one: {error:#}",
                        hook.credential.mode()
                    ));
                    return;
                }
                Err(_) => {
                    heartbeat.skipped(format!(
                        "RAIL_AUTH_MODE={} credential took over {}s, so it was not sent",
                        hook.credential.mode(),
                        WEBHOOK_FLUSH_DEADLINE.as_secs()
                    ));
                    return;
                }
            };
        heartbeat.send(taps_attached, authorization.as_deref());
    }

    pub fn heartbeat_settings(&self) -> Option<&Heartbeat> {
        self.heartbeat.as_ref()
    }

    /// True when neither destination is configured — the caller warns rather
    /// than discovering later that a long capture went nowhere.
    pub fn is_silent(&self) -> bool {
        self.file.is_none()
            && self.webhook.is_none()
            && self.observed.is_none()
            && self.served.is_none()
    }

    /// Delivers one interaction: to the readers on the host, and then,
    /// through the record step, to the file and the webhook.
    ///
    /// An error ends the capture, and the caller stops reading and calls
    /// `shutdown`, which sends what the webhook had buffered. It is a failed
    /// write, or the record step failing on this interaction
    /// (`sanitize::StepFailure`). In the second case the interaction is not
    /// written or sent, as captured or otherwise, and every later call is
    /// refused: a sink that cannot sanitize delivers nothing more.
    pub async fn emit(&mut self, event: &Value) -> Result<()> {
        if self.step_failed {
            anyhow::bail!("capture has stopped: the record step failed on an earlier record");
        }

        // The readers that stay on the host come first, and read the
        // interaction as captured. What they keep is counts and keyed
        // digests. After the record step, served values would digest a
        // marker in place of the value the agent was served.
        if let Some(summary) = self.observed.as_mut() {
            summary.note(event);
        }
        if let Some(served) = self.served.as_mut() {
            served.note(event);
        }

        // Then the record step, and only what it hands back goes on to the
        // file and the webhook. An interaction it does not change goes on as
        // captured. One it fails on goes nowhere: the failure is passed up
        // from here, before either is reached.
        let event = match &self.text_sanitizer {
            None => Cow::Borrowed(event),
            Some(step) => match step.sanitize(event) {
                Ok(Some(sanitized)) => Cow::Owned(sanitized),
                Ok(None) => Cow::Borrowed(event),
                Err(failure) => {
                    self.step_failed = true;
                    return Err(failure.into());
                }
            },
        };

        if let Some(file) = self.file.as_mut() {
            // One JSON object per line, flushed each time: a capture that is
            // killed should leave every interaction it already reported.
            writeln!(file, "{}", serde_json::to_string(&*event)?)?;
            file.flush()?;
        }
        self.written += 1;

        if let Some(hook) = self.webhook.as_mut() {
            hook.batch.push(event.into_owned());
            if hook.batch.len() >= hook.batch_size {
                hook.flush(&self.session_id, &self.capture_start).await;
            }
        }
        Ok(())
    }

    /// Called on the timer, so a partial batch still leaves on a quiet link.
    pub async fn flush_if_due(&mut self) {
        if let Some(summary) = self.observed.as_mut() {
            summary.write_if_due();
        }
        if let Some(served) = self.served.as_mut() {
            served.write_if_due();
        }
        if let Some(hook) = self.webhook.as_mut() {
            if !hook.batch.is_empty() && hook.last_flush.elapsed() >= hook.flush_interval {
                hook.flush(&self.session_id, &self.capture_start).await;
            }
        }
    }

    pub async fn shutdown(&mut self) {
        // First, since it waits on no receiver: a webhook slow to answer can
        // use up the stop grace.
        if let Some(summary) = self.observed.as_mut() {
            summary.finish();
        }
        if let Some(served) = self.served.as_mut() {
            served.finish();
        }
        if let Some(hook) = self.webhook.as_mut() {
            hook.flush(&self.session_id, &self.capture_start).await;
            if hook.failures > 0 {
                log::warn!("{} webhook batch(es) failed to deliver", hook.failures);
            }
        }
        if let Some(file) = self.file.as_mut() {
            let _ = file.flush();
        }
    }

    pub fn written(&self) -> u64 {
        self.written
    }
}

impl Webhook {
    /// A failed batch is logged and dropped, never retried indefinitely and
    /// never fatal: the collector's job is to observe the agent, and it must
    /// not become the reason the host falls over when the sink is down.
    async fn flush(&mut self, session_id: &str, capture_start: &str) {
        if self.batch.is_empty() {
            return;
        }
        let interactions = std::mem::take(&mut self.batch);
        let batches = split_webhook_batches(
            interactions,
            session_id,
            capture_start,
            MAX_WEBHOOK_PAYLOAD_BYTES,
            MAX_WEBHOOK_STRUCTURE_TOKENS,
            MAX_WEBHOOK_ITEMS,
        );
        let batch_count = batches.len();
        let deadline = tokio::time::Instant::now() + WEBHOOK_FLUSH_DEADLINE;

        // One credential for the whole flush, inside the same deadline. One
        // that cannot be produced drops the batches rather than sending them
        // anonymously (RM-F2).
        let authorization = match tokio::time::timeout_at(deadline, self.credential.authorization())
            .await
        {
            Ok(Ok(authorization)) => authorization,
            Ok(Err(error)) => {
                self.failures += batch_count as u64;
                log::warn!(
                    "RAIL_AUTH_MODE={} could not produce a credential; dropping {batch_count} \
                     webhook batch(es) rather than sending them anonymously: {error:#}",
                    self.credential.mode()
                );
                self.last_flush = Instant::now();
                return;
            }
            Err(_) => {
                self.failures += batch_count as u64;
                log::warn!(
                    "RAIL_AUTH_MODE={} credential took over {}s; dropping {batch_count} webhook batch(es)",
                    self.credential.mode(),
                    WEBHOOK_FLUSH_DEADLINE.as_secs()
                );
                self.last_flush = Instant::now();
                return;
            }
        };

        // Read once per flush too, so a rotated file needs no restart. One
        // that can't be read drops the batches, as a credential does: a
        // capture without the token never counts toward a guardrail, and the
        // operator asked for one.
        let raildash_token = match self.raildash_token.as_ref().map(RailDashToken::value) {
            None => None,
            Some(Ok(token)) => Some(token),
            Some(Err(error)) => {
                self.failures += batch_count as u64;
                log::warn!(
                    "RailDash's write token could not be read; dropping {batch_count} webhook \
                     batch(es) rather than sending them without it: {error:#}"
                );
                self.last_flush = Instant::now();
                return;
            }
        };

        for (batch_index, interactions) in batches.into_iter().enumerate() {
            let count = interactions.len();
            let body = webhook_body(interactions, session_id, capture_start);
            if body.len() > MAX_WEBHOOK_PAYLOAD_BYTES {
                // A single interaction cannot be split without changing its
                // meaning. AgentSight's body caps keep normal interactions
                // below this; make an upstream contract violation visible.
                log::warn!(
                    "single webhook interaction is {} bytes (limit {})",
                    body.len(),
                    MAX_WEBHOOK_PAYLOAD_BYTES
                );
            }

            let mut request = self
                .client
                .post(&self.url)
                .header(reqwest::header::CONTENT_TYPE, "application/json");
            if let Some(value) = authorization.as_deref() {
                request = request.header(reqwest::header::AUTHORIZATION, value);
            }
            if let Some(token) = raildash_token.as_deref() {
                request = request.header("X-RailDash-Token", token);
            }
            let request = request.body(body).send();
            match tokio::time::timeout_at(deadline, request).await {
                Ok(Ok(resp)) if resp.status().is_success() => {
                    log::debug!("delivered {count} interaction(s)");
                }
                Ok(Ok(resp)) => {
                    self.failures += 1;
                    log::warn!(
                        "webhook returned {} for {count} interaction(s)",
                        resp.status()
                    );
                }
                Ok(Err(error)) => {
                    self.failures += 1;
                    // Without the URL: reqwest's would quote its userinfo.
                    log::warn!(
                        "webhook POST failed for {count} interaction(s): {}",
                        error.without_url()
                    );
                }
                Err(_) => {
                    let dropped = batch_count - batch_index;
                    self.failures += dropped as u64;
                    log::warn!(
                        "webhook flush exceeded {}s; dropping {dropped} remaining batch(es)",
                        WEBHOOK_FLUSH_DEADLINE.as_secs()
                    );
                    break;
                }
            }
        }
        self.last_flush = Instant::now();
    }
}

/// Split on the bytes serde will actually send, including JSON escaping.
fn split_webhook_batches(
    interactions: Vec<Value>,
    session_id: &str,
    capture_start: &str,
    max_bytes: usize,
    max_tokens: usize,
    max_items: usize,
) -> Vec<Vec<Value>> {
    let envelope_bytes = webhook_body(Vec::new(), session_id, capture_start).len();
    let envelope_tokens = value_structure_tokens(&serde_json::json!({
        "session_id": session_id,
        "agent": "railmon",
        "capture_start": capture_start,
        "interactions": [],
    }));
    let mut batches = Vec::new();
    let mut current = Vec::new();
    let mut current_bytes = envelope_bytes;
    let mut current_tokens = envelope_tokens;

    for interaction in interactions {
        let item_bytes = serde_json::to_vec(&interaction)
            .expect("serializing a serde_json::Value cannot fail")
            .len();
        let item_tokens = value_structure_tokens(&interaction);
        let comma = usize::from(!current.is_empty());
        if !current.is_empty()
            && (current.len() >= max_items
                || current_bytes + comma + item_bytes > max_bytes
                || current_tokens + comma + item_tokens > max_tokens)
        {
            batches.push(std::mem::take(&mut current));
            current_bytes = envelope_bytes;
            current_tokens = envelope_tokens;
        }
        current_bytes += usize::from(!current.is_empty()) + item_bytes;
        current_tokens += usize::from(!current.is_empty()) + item_tokens;
        current.push(interaction);
    }
    if !current.is_empty() {
        batches.push(current);
    }
    batches
}

/// JSON punctuation outside strings, matching RailDash's allocation guard.
fn value_structure_tokens(value: &Value) -> usize {
    let mut tokens = 0;
    let mut stack = vec![value];
    while let Some(value) = stack.pop() {
        match value {
            Value::Array(items) => {
                tokens += 2 + items.len().saturating_sub(1);
                stack.extend(items);
            }
            Value::Object(map) => {
                // Braces, one colon per member, and commas between members.
                tokens += 2 + map.len() + map.len().saturating_sub(1);
                stack.extend(map.values());
            }
            _ => {}
        }
    }
    tokens
}

fn webhook_body(interactions: Vec<Value>, session_id: &str, capture_start: &str) -> Vec<u8> {
    // Rail Center's POST /v1/interactions takes an envelope —
    // InteractionBatchRequest, with session_id required — not a bare array.
    // RailDash accepts the same envelope for both paired and raw modes.
    serde_json::to_vec(&serde_json::json!({
        "session_id": session_id,
        "agent": "railmon",
        "capture_start": capture_start,
        "interactions": interactions,
    }))
    .expect("serializing a serde_json::Value cannot fail")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn a_sink_with_no_destination_says_so() {
        let s = Sink::new(
            None,
            None,
            10,
            Duration::from_secs(2),
            "s-1",
            "2026-08-13T00:00:00Z",
        )
        .unwrap();
        assert!(s.is_silent());
    }

    #[tokio::test]
    async fn jsonl_is_one_object_per_line_and_appends() {
        let dir = std::env::temp_dir().join(format!("railmon-test-{}", std::process::id()));
        let path = dir.join("out.jsonl");
        let _ = std::fs::remove_file(&path);

        let mut s = Sink::new(
            Some(&path),
            None,
            10,
            Duration::from_secs(2),
            "s-1",
            "2026-08-13T00:00:00Z",
        )
        .unwrap();
        s.emit(&json!({"interaction_id": "a"})).await.unwrap();
        s.emit(&json!({"interaction_id": "b"})).await.unwrap();
        s.shutdown().await;

        let body = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<_> = body.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            serde_json::from_str::<Value>(lines[0]).unwrap()["interaction_id"],
            "a"
        );
        assert_eq!(s.written(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_missing_parent_directory_is_created_rather_than_failing_late() {
        let dir = std::env::temp_dir().join(format!("railmon-nested-{}", std::process::id()));
        let path = dir.join("deep").join("out.jsonl");
        let _ = std::fs::remove_dir_all(&dir);

        let mut s = Sink::new(
            Some(&path),
            None,
            10,
            Duration::from_secs(2),
            "s-1",
            "2026-08-13T00:00:00Z",
        )
        .unwrap();
        s.emit(&json!({"ok": true})).await.unwrap();
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn webhook_batches_split_on_serialized_bytes_and_preserve_order() {
        let interactions = vec![
            json!({"id": 1, "body": "\u{0001}".repeat(40)}),
            json!({"id": 2, "body": "\u{0001}".repeat(40)}),
            json!({"id": 3, "body": "\u{0001}".repeat(40)}),
        ];
        let one_item_limit =
            webhook_body(vec![interactions[0].clone()], "s-1", "2026-08-13T00:00:00Z").len();

        let batches = split_webhook_batches(
            interactions,
            "s-1",
            "2026-08-13T00:00:00Z",
            one_item_limit,
            usize::MAX,
            usize::MAX,
        );
        assert_eq!(batches.len(), 3);
        assert_eq!(
            batches
                .iter()
                .flat_map(|batch| batch.iter().map(|item| item["id"].as_u64().unwrap()))
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert!(batches.into_iter().all(|batch| {
            webhook_body(batch, "s-1", "2026-08-13T00:00:00Z").len() <= one_item_limit
        }));
    }

    #[test]
    fn webhook_batches_also_split_before_raildashs_structure_limit() {
        let interactions = vec![
            json!({"id": 1, "body": [{}, {}, {}]}),
            json!({"id": 2, "body": [{}, {}, {}]}),
        ];
        let one_item_tokens = value_structure_tokens(&serde_json::json!({
            "session_id": "s-1",
            "agent": "railmon",
            "capture_start": "start",
            "interactions": [interactions[0].clone()],
        }));
        let batches = split_webhook_batches(
            interactions,
            "s-1",
            "start",
            usize::MAX,
            one_item_tokens,
            usize::MAX,
        );
        assert_eq!(batches.len(), 2);
        assert!(batches.into_iter().all(|batch| {
            value_structure_tokens(
                &serde_json::from_slice::<Value>(&webhook_body(batch, "s-1", "start")).unwrap(),
            ) <= one_item_tokens
        }));
    }

    #[test]
    fn webhook_batches_never_exceed_raildashs_item_limit() {
        let interactions = (0..1_001).map(|id| json!({"id": id})).collect();
        let batches =
            split_webhook_batches(interactions, "s-1", "start", usize::MAX, usize::MAX, 1_000);
        assert_eq!(batches.iter().map(Vec::len).collect::<Vec<_>>(), [1_000, 1]);
    }

    fn webhook_sink(url: &str) -> Sink {
        Sink::new(
            None,
            Some(url),
            1,
            Duration::from_secs(2),
            "s-1",
            "2026-08-13T00:00:00Z",
        )
        .unwrap()
    }

    #[tokio::test]
    async fn without_a_raildash_token_batches_carry_no_header_and_no_heartbeat_goes() {
        let (origin, seen) = crate::heartbeat::tests::fake_receiver(vec![200]);
        let mut s = webhook_sink(&format!("{origin}/webhook/http-interactions"))
            .with_raildash_token(None, Duration::from_secs(60))
            .unwrap();
        assert_eq!(s.heartbeat_interval(), None);
        s.heartbeat(1).await;
        s.emit(&json!({"id": 1})).await.unwrap();
        let requests = seen.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0]
                .0
                .starts_with("post /webhook/http-interactions "),
            "{}",
            requests[0].0
        );
        assert!(
            !requests[0].0.contains("x-raildash-token"),
            "{}",
            requests[0].0
        );
    }

    #[tokio::test]
    async fn the_raildash_token_rides_beside_the_credential_and_is_reread() {
        let (origin, seen) = crate::heartbeat::tests::fake_receiver(vec![200, 200]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "dash-1\n").unwrap();
        let credential = Credential::from_lookup(|name| match name {
            "RAIL_AUTH_MODE" => Some("bearer".into()),
            "RAIL_AUTH_TOKEN" => Some("rc-1".into()),
            _ => None,
        })
        .unwrap();
        let mut s = webhook_sink(&format!("{origin}/webhook/http-interactions"))
            .with_credential(credential)
            .with_raildash_token(
                Some(RailDashToken::File(path.clone())),
                Duration::from_secs(60),
            )
            .unwrap();
        assert_eq!(s.heartbeat_interval(), Some(Duration::from_secs(60)));
        assert_eq!(
            s.heartbeat_settings().map(Heartbeat::logged_url),
            Some(format!("{origin}/webhook/heartbeat").as_str())
        );

        s.emit(&json!({"id": 1})).await.unwrap();
        std::fs::write(&path, "dash-2\n").unwrap();
        s.emit(&json!({"id": 2})).await.unwrap();

        let requests = seen.lock().unwrap();
        assert_eq!(requests.len(), 2);
        for ((head, _), token) in requests.iter().zip(["dash-1", "dash-2"]) {
            assert!(
                head.contains(&format!("x-raildash-token: {token}\r\n")),
                "{head}"
            );
            assert!(head.contains("authorization: bearer rc-1\r\n"), "{head}");
        }
    }

    #[tokio::test]
    async fn a_heartbeat_presents_the_webhook_credential_or_is_not_sent() {
        let (origin, seen) = crate::heartbeat::tests::fake_receiver(vec![200, 200]);
        let dir = tempfile::tempdir().unwrap();
        let rc_token = dir.path().join("rc-token");
        std::fs::write(&rc_token, "rc-1\n").unwrap();
        let credential = Credential::from_lookup(|name| match name {
            "RAIL_AUTH_MODE" => Some("bearer".into()),
            "RAIL_AUTH_TOKEN_FILE" => Some(rc_token.to_str().unwrap().into()),
            _ => None,
        })
        .unwrap();
        let mut s = webhook_sink(&format!("{origin}/webhook/http-interactions"))
            .with_credential(credential)
            .with_raildash_token(
                Some(RailDashToken::Value("dash".into())),
                Duration::from_secs(60),
            )
            .unwrap();

        s.heartbeat(1).await;
        s.heartbeat.as_mut().unwrap().settle().await;
        // The credential can no longer be produced: skipped, not sent bare.
        std::fs::remove_file(&rc_token).unwrap();
        s.heartbeat(1).await;
        s.heartbeat.as_mut().unwrap().settle().await;

        let requests = seen.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let head = &requests[0].0;
        assert!(head.starts_with("post /webhook/heartbeat "), "{head}");
        assert!(head.contains("authorization: bearer rc-1\r\n"), "{head}");
        assert!(head.contains("x-raildash-token: dash\r\n"), "{head}");
    }

    #[tokio::test]
    async fn an_unreadable_raildash_token_drops_the_batch_rather_than_sending_it_bare() {
        let (origin, seen) = crate::heartbeat::tests::fake_receiver(vec![200]);
        let dir = tempfile::tempdir().unwrap();
        let mut s = webhook_sink(&origin)
            .with_raildash_token(
                Some(RailDashToken::File(dir.path().join("missing"))),
                Duration::from_secs(60),
            )
            .unwrap();
        s.emit(&json!({"id": 1})).await.unwrap();
        assert!(seen.lock().unwrap().is_empty());
        assert_eq!(s.webhook.as_ref().unwrap().failures, 1);
    }

    #[tokio::test]
    async fn a_token_without_a_webhook_changes_nothing() {
        let s = Sink::new(
            None,
            None,
            10,
            Duration::from_secs(2),
            "s-1",
            "2026-08-13T00:00:00Z",
        )
        .unwrap()
        .with_raildash_token(
            Some(RailDashToken::Value("t".into())),
            Duration::from_secs(60),
        )
        .unwrap();
        assert_eq!(s.heartbeat_interval(), None);
    }

    // ── the record step ─────────────────────────────────────────────────

    const KEY: &str = "sk-ant-api03-abcdefghijklmnop";
    const EMAIL: &str = "alice@example.com";
    const REPLY: &str = "Sent to alice@example.com today";

    fn text_sanitizer() -> TextSanitizer {
        let unset = |_: &str| None;
        let policy = crate::sanitize::Policy::load(unset, Path::new("/nowhere/sanitize.json"))
            .unwrap()
            .unwrap();
        TextSanitizer::new(&policy).unwrap()
    }

    /// A conversation with a model behind a gateway: a model request to a
    /// host and a path that are not a provider's, with a reply that is not
    /// in a model's shape. Served values read that reply, and the record
    /// step changes it.
    fn conversation() -> Value {
        json!({
            "timestamp": "2026-12-06T10:00:00.000000Z",
            "timestamp_ns": 1_796_551_200_000_000_000u64,
            "pid": 4242,
            "tid": 4243,
            "request": {
                "method": "POST",
                "path": "/api/chat",
                "headers": {"host": "gateway.internal"},
                "body": {"model": "m-1", "messages": [
                    {"role": "user", "content": format!("write to {EMAIL} with {KEY}")},
                ]},
            },
            "response": {
                "status_code": 200,
                "body": {"content": REPLY, "reference": "Order RG-2026-0417 shipped"},
            },
            "request_size": 120,
            "response_size": 80,
            "latency_ms": 12.5,
        })
    }

    /// A reply that is no conversation with a model, with the same address.
    fn profile() -> Value {
        json!({
            "request": {"method": "GET", "path": "/v1/me", "headers": {"host": "crm.example"}},
            "response": {"status_code": 200, "body": {"email": EMAIL, "note": REPLY}},
        })
    }

    fn rows() -> Vec<Value> {
        let pair = conversation();
        let row = crate::interaction::to_runtime_interaction(
            &pair,
            Some("s-1"),
            Some("2026-08-13T00:00:00Z"),
            "railmon",
        );
        vec![pair, row, profile()]
    }

    fn read_json(path: &Path) -> Value {
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn the_record_step_changes_what_leaves_and_not_what_the_host_keeps() {
        // One capture, with the step off and with it on. The install key is
        // the same for both, so the digests of served values compare.
        let mut runs = Vec::new();
        for on in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let state = dir.path().join("state");
            std::fs::create_dir(&state).unwrap();
            std::fs::write(state.join(crate::served::KEY_FILE), [7u8; 32]).unwrap();
            let output = dir.path().join("out.jsonl");
            let summary = dir.path().join("summary.json");

            let mut s = Sink::new(
                Some(&output),
                None,
                10,
                Duration::from_secs(2),
                "s-1",
                "2026-08-13T00:00:00Z",
            )
            .unwrap()
            .with_observed(ObservedSummary::open(&summary, Duration::ZERO))
            .with_served(ServedValues::open(&state, Duration::ZERO).unwrap());
            if on {
                s = s.with_text_sanitizer(text_sanitizer());
            }
            for row in rows() {
                s.emit(&row).await.unwrap();
            }
            s.shutdown().await;
            assert_eq!(s.written(), 3);

            let lines: Vec<Value> = std::fs::read_to_string(&output)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let summary = read_json(&summary);
            let served = read_json(&state.join(crate::served::SERVED_FILE));
            // The times of the two runs differ, and nothing else may.
            let values: Vec<Value> = served["values"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| json!([row[0], row[1]]))
                .collect();
            runs.push((
                lines,
                json!([summary["network_targets"], summary["uncounted_requests"]]),
                json!([served["sources"], values, served["evicted"]]),
            ));
        }
        let (captured, summary_off, served_off) = &runs[0];
        let (sanitized, summary_on, served_on) = &runs[1];

        // The two readers that stay on the host kept the same.
        assert_eq!(summary_on, summary_off);
        assert_eq!(served_on, served_off);
        assert_eq!(
            summary_on[0],
            json!([
                {"host": "gateway.internal", "count": 2, "error_count": 0},
                {"host": "crm.example", "count": 1, "error_count": 0},
            ])
        );
        // What they kept of the gateway's reply is the reply as captured:
        // the digest of its words, the address among them.
        let digests: Vec<String> = crate::served::value_messages(REPLY)
            .iter()
            .map(|message| {
                crate::served::hmac_sha256(&[7u8; 32], message.as_bytes())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect()
            })
            .collect();
        assert!(!digests.is_empty());
        for digest in &digests {
            let mut hosts: Vec<&str> = served_on[1]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row[0] == digest.as_str())
                .flat_map(|row| row[1].as_array().unwrap())
                .map(|index| &served_on[0][index.as_u64().unwrap() as usize])
                .map(|source| source["host"].as_str().unwrap())
                .collect();
            hosts.sort_unstable();
            assert_eq!(hosts, ["crm.example", "gateway.internal"], "{digest}");
        }

        // With the step off the file holds each row as captured.
        assert_eq!(captured, &rows());
        // With it on, the conversation's two rows are the ones the step
        // hands back, and the other row is the captured one.
        let step = text_sanitizer();
        let wanted: Vec<Value> = rows()
            .iter()
            .map(|row| step.sanitize(row).unwrap().unwrap_or_else(|| row.clone()))
            .collect();
        assert_eq!(sanitized, &wanted);
        for (row, captured) in sanitized.iter().zip(captured).take(2) {
            let line = row.to_string();
            assert!(!line.contains(EMAIL) && !line.contains(KEY), "{line}");
            assert!(line.contains("[redacted:person]"), "{line}");
            assert!(line.contains("[redacted:credential]"), "{line}");
            assert_ne!(row, captured);
        }
        assert_eq!(sanitized[2], captured[2]);
        assert!(sanitized[2].to_string().contains(EMAIL));
    }

    #[tokio::test]
    async fn the_webhook_is_sent_the_rows_the_record_step_hands_back() {
        let (origin, seen) = crate::heartbeat::tests::fake_receiver(vec![200, 200, 200]);
        let mut s = webhook_sink(&format!("{origin}/webhook/http-interactions"))
            .with_text_sanitizer(text_sanitizer());
        for row in rows() {
            s.emit(&row).await.unwrap();
        }
        s.shutdown().await;

        let step = text_sanitizer();
        let requests = seen.lock().unwrap();
        assert_eq!(requests.len(), 3);
        for ((_, body), row) in requests.iter().zip(rows()) {
            let sent: Value = serde_json::from_str(body).unwrap();
            let wanted = step.sanitize(&row).unwrap().unwrap_or_else(|| row.clone());
            assert_eq!(sent["interactions"], json!([wanted]));
        }
        for (_, body) in requests.iter().take(2) {
            assert!(!body.contains(EMAIL) && !body.contains(KEY), "{body}");
            assert!(body.contains("[redacted:person]"), "{body}");
        }
        assert!(requests[2].1.contains(EMAIL));
    }

    #[tokio::test]
    async fn a_reply_whose_request_was_dropped_is_sanitized_in_the_file_and_the_webhook() {
        // The pipeline writes a null for a request it has no method or path
        // for. The reply beside it is a model's by its shape.
        let mut pair = conversation();
        pair["request"] = Value::Null;
        pair["response"]["body"] = json!({
            "type": "message",
            "role": "assistant",
            "content": [{"type": "text", "text": format!("write to {EMAIL} with {KEY}")}],
        });
        let row = crate::interaction::to_runtime_interaction(
            &pair,
            Some("s-1"),
            Some("2026-08-13T00:00:00Z"),
            "railmon",
        );

        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("out.jsonl");
        let (origin, seen) = crate::heartbeat::tests::fake_receiver(vec![200, 200]);
        let mut s = Sink::new(
            Some(&output),
            Some(&format!("{origin}/webhook/http-interactions")),
            1,
            Duration::from_secs(2),
            "s-1",
            "2026-08-13T00:00:00Z",
        )
        .unwrap()
        .with_text_sanitizer(text_sanitizer());
        for row in [&pair, &row] {
            assert!(row.to_string().contains(EMAIL) && row.to_string().contains(KEY));
            s.emit(row).await.unwrap();
        }
        s.shutdown().await;
        assert_eq!(s.written(), 2);

        let written = std::fs::read_to_string(&output).unwrap();
        assert_eq!(written.lines().count(), 2);
        let requests = seen.lock().unwrap();
        assert_eq!(requests.len(), 2);
        for text in written
            .lines()
            .chain(requests.iter().map(|(_, body)| body.as_str()))
        {
            assert!(!text.contains(EMAIL) && !text.contains(KEY), "{text}");
            assert!(text.contains("[redacted:person]"), "{text}");
            assert!(text.contains("[redacted:credential]"), "{text}");
        }
    }

    #[tokio::test]
    async fn without_the_record_step_the_webhook_is_sent_each_row_as_captured() {
        let (origin, seen) = crate::heartbeat::tests::fake_receiver(vec![200]);
        let mut s = webhook_sink(&format!("{origin}/webhook/http-interactions"));
        s.emit(&conversation()).await.unwrap();
        let requests = seen.lock().unwrap();
        let sent: Value = serde_json::from_str(&requests[0].1).unwrap();
        assert_eq!(sent["interactions"], json!([conversation()]));
    }

    #[tokio::test]
    async fn a_record_the_step_fails_on_ends_the_capture_and_is_in_neither_output() {
        use crate::sanitize::{Kind, StepFailure};
        let (origin, seen) = crate::heartbeat::tests::fake_receiver(vec![200]);
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("out.jsonl");
        let unset = |_: &str| None;
        let policy = crate::sanitize::Policy::load(unset, Path::new("/nowhere/sanitize.json"))
            .unwrap()
            .unwrap();
        // The webhook holds what it is given until `shutdown`.
        let mut s = Sink::new(
            Some(&output),
            Some(&format!("{origin}/webhook/http-interactions")),
            10,
            Duration::from_secs(3600),
            "s-1",
            "2026-08-13T00:00:00Z",
        )
        .unwrap()
        .with_text_sanitizer(TextSanitizer::failing(&policy, Kind::Email, "unreadable"));

        // Three conversations, and the step cannot read the second.
        let first = conversation();
        let mut second = conversation();
        second["timestamp"] = json!("2026-12-06T10:00:01.000000Z");
        second["request"]["body"]["messages"][0]["content"] =
            json!(format!("unreadable: write to {EMAIL} with {KEY}"));
        let mut third = conversation();
        third["timestamp"] = json!("2026-12-06T10:00:02.000000Z");

        s.emit(&first).await.unwrap();
        let error = s.emit(&second).await.unwrap_err();
        assert!(error.downcast_ref::<StepFailure>().is_some(), "{error:#}");
        // What a caller logs of it: the rule and the record, and no value.
        for said in [
            format!("{error}"),
            format!("{error:#}"),
            format!("{error:?}"),
        ] {
            assert!(said.contains("its email rule failed"), "{said}");
            assert!(
                said.contains("the record of 2026-12-06T10:00:01.000000Z"),
                "{said}"
            );
            for value in [EMAIL, KEY, "unreadable", "write to"] {
                assert!(!said.contains(value), "{value} in {said}");
            }
        }
        // The capture has ended. A caller that goes on is refused.
        let refused = s.emit(&third).await.unwrap_err();
        assert!(
            refused.to_string().contains("capture has stopped"),
            "{refused}"
        );
        assert!(refused.downcast_ref::<StepFailure>().is_none());
        s.shutdown().await;
        assert_eq!(s.written(), 1);

        // The first is in both outputs, as sanitized. The second and the
        // third are in neither, as captured or otherwise.
        let wanted = text_sanitizer().sanitize(&first).unwrap().unwrap();
        let file = std::fs::read_to_string(&output).unwrap();
        let lines: Vec<Value> = file
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines, std::slice::from_ref(&wanted));
        let requests = seen.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let sent: Value = serde_json::from_str(&requests[0].1).unwrap();
        assert_eq!(sent["interactions"], json!([wanted]));
        for output in [&file, &requests[0].1] {
            assert!(!output.contains("unreadable"), "{output}");
            assert!(!output.contains("10:00:01") && !output.contains("10:00:02"));
            assert!(!output.contains(EMAIL) && !output.contains(KEY), "{output}");
        }
    }
}
