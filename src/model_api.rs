//! What tells a model API's traffic from any other.
//!
//! Four tests: the request went to a model provider's host; it went to a
//! model API's path and its reply has a model's shape; its body has a model
//! request's shape; it went to a model API's path and its body carries a
//! conversation.
//!
//! Two readers ask. Served values (`served.rs`) leave a model's replies out,
//! since what a model wrote is not a value an API served the agent: they ask
//! `model_provider`, the first two tests. The sanitizer's record step
//! (`sanitize.rs`) changes the text of a model conversation and of no other
//! record: it asks all four, since the second waits for a reply and a
//! request can leave without one, and the third asks for a `model` member a
//! request can leave out. Each test is written once, here, so the two
//! readers cannot come to mean two things by a model provider.

use serde_json::Value;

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

/// The text of a body the record carries as text and not as a parsed JSON
/// object. The pipeline wraps whatever is not a JSON object as
/// `{"raw": text}`: an event stream, a top-level array, a form, and a JSON
/// object the capture cut short.
pub(crate) fn body_text(body: &Value) -> Option<&str> {
    match body {
        Value::String(text) => Some(text),
        Value::Object(members) if members.len() == 1 => members.get("raw").and_then(Value::as_str),
        _ => None,
    }
}

/// `body_text`, to change it in place.
pub(crate) fn body_text_mut(body: &mut Value) -> Option<&mut String> {
    match body {
        Value::String(text) => Some(text),
        Value::Object(members) if members.len() == 1 => match members.get_mut("raw") {
            Some(Value::String(text)) => Some(text),
            _ => None,
        },
        _ => None,
    }
}

/// A captured body as JSON: the object the pipeline parsed, or its `raw`
/// text parsed (a top-level array), or each `data:` line of an
/// event-stream that is JSON.
pub(crate) fn body_documents(body: Option<&Value>) -> Vec<Value> {
    let Some(body) = body else {
        return Vec::new();
    };
    let raw = match (body_text(body), body) {
        (Some(text), _) => text,
        (None, Value::Object(_)) => return vec![body.clone()],
        (None, _) => return Vec::new(),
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

/// Whether a response body is a model API's: a chat or text completion
/// (`choices`, `object: chat.completion*`), a Responses API reply
/// (`object: response`, `output`), an Anthropic message or its stream
/// events (`type: message` with `role: assistant`, `message_*`,
/// `content_block_*`), or Gemini's `candidates`.
pub(crate) fn model_reply(documents: &[Value]) -> bool {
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

/// A known model provider's host, with or without a port.
pub(crate) fn model_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let host = host.split(':').next().unwrap_or("");
    MODEL_HOSTS.contains(&host)
        || (host.starts_with("bedrock-runtime.") && host.ends_with(".amazonaws.com"))
}

/// A model API's path, whatever host serves it. The query is not read.
pub(crate) fn model_path(path: &str) -> bool {
    let path = path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    MODEL_PATHS.iter().any(|p| path.ends_with(p))
}

/// A known model provider's host, or a model API path whose reply is
/// shaped like a model's (a proxy or a local model server). A path alone
/// isn't enough: Microsoft Graph's `/v1.0/me/messages` and Gmail's
/// `/users/me/messages` end the same way and serve mail.
pub(crate) fn model_provider(host: &str, path: &str, documents: &[Value]) -> bool {
    model_host(host) || (model_path(path) && model_reply(documents))
}

/// Whether a request body is a model request's: a JSON object with a `model`
/// member and a `messages` or an `input` member. It is RailDash's test for
/// one (`body_kinds.is_model_request`), so a record this names is one
/// RailDash reads as a model request too.
///
/// A body carried as text is one where the text begins with `{` and holds
/// those member names, each in its quotes. That is a request the capture
/// cut short: what is left of it is not JSON, and the names are still there
/// to be read.
pub(crate) fn model_request(body: Option<&Value>) -> bool {
    let Some(body) = body else {
        return false;
    };
    if let Some(text) = body_text(body) {
        return text.starts_with('{')
            && text.contains("\"model\"")
            && (text.contains("\"messages\"") || text.contains("\"input\""));
    }
    body.as_object().is_some_and(|members| {
        members.contains_key("model")
            && (members.contains_key("messages") || members.contains_key("input"))
    })
}

/// The members a model API's request carries its conversation in, each
/// with the name as a JSON text spells it: `messages` (Anthropic, chat
/// completions), `input` (Responses) and `contents` (Gemini).
const CONVERSATION_MEMBERS: [(&str, &str); 3] = [
    ("messages", "\"messages\""),
    ("input", "\"input\""),
    ("contents", "\"contents\""),
];

/// Whether a request body carries a conversation as a model API's does: a
/// JSON object with a `messages`, an `input` or a `contents` member.
///
/// It asks for no `model` member, so alone it says less than
/// `model_request`: it is for a request that went to a model API's path
/// (`model_path`), where the path says the rest. Such a request can name
/// its model in the path and not in the body, as Gemini's does and an Azure
/// OpenAI deployment's.
///
/// A body carried as text is one where the text begins with `{` and holds
/// one of those names in its quotes. That is a request the capture cut
/// short, and its `model` member can stand past the cut: the OpenAI and
/// Anthropic SDKs write `messages` first.
pub(crate) fn conversation_body(body: Option<&Value>) -> bool {
    let Some(body) = body else {
        return false;
    };
    if let Some(text) = body_text(body) {
        return text.starts_with('{')
            && CONVERSATION_MEMBERS
                .iter()
                .any(|(_, spelled)| text.contains(*spelled));
    }
    body.as_object().is_some_and(|members| {
        CONVERSATION_MEMBERS
            .iter()
            .any(|(name, _)| members.contains_key(*name))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_body_is_text_as_a_string_or_as_the_pipelines_wrap() {
        assert_eq!(body_text(&json!({"raw": "a=1&b=2"})), Some("a=1&b=2"));
        assert_eq!(body_text(&json!("a=1&b=2")), Some("a=1&b=2"));
        // A parsed object, whatever its members are called.
        for parsed in [
            json!({}),
            json!({"model": "m"}),
            json!({"raw": "text", "more": 1}),
            json!({"raw": {"nested": true}}),
            json!({"raw": 7}),
        ] {
            assert_eq!(body_text(&parsed), None, "{parsed}");
        }
        for other in [json!(null), json!(7), json!([1, 2])] {
            assert_eq!(body_text(&other), None, "{other}");
        }
    }

    #[test]
    fn a_body_read_to_change_is_the_one_read_to_look() {
        for mut body in [
            json!({"raw": "a=1"}),
            json!("a=1"),
            json!({"model": "m"}),
            json!({"raw": "text", "more": 1}),
            json!({"raw": 7}),
            json!(null),
            json!([1, 2]),
        ] {
            let read = body_text(&body).map(str::to_owned);
            assert_eq!(body_text_mut(&mut body).cloned(), read);
        }
        let mut body = json!({"raw": "a=1"});
        body_text_mut(&mut body).unwrap().push_str("&b=2");
        assert_eq!(body, json!({"raw": "a=1&b=2"}));
    }

    #[test]
    fn a_host_is_a_providers_with_or_without_a_port_and_in_any_case() {
        for host in [
            "api.anthropic.com",
            "API.OpenAI.com",
            "api.anthropic.com:443",
            "generativelanguage.googleapis.com",
            "bedrock-runtime.amazonaws.com",
            "bedrock-runtime.us-east-1.amazonaws.com",
        ] {
            assert!(model_host(host), "{host}");
        }
        for host in [
            "",
            "unknown",
            "chatgpt.com",
            "llm-proxy.internal",
            "api.anthropic.com.evil.example",
            "notapi.openai.com",
            "bedrock-runtime.example.com",
            "bedrock.us-east-1.amazonaws.com",
        ] {
            assert!(!model_host(host), "{host}");
        }
    }

    #[test]
    fn a_path_is_a_model_apis_by_its_end_and_not_by_its_query() {
        for path in [
            "/v1/messages",
            "/v1/messages?beta=true",
            "/V1/Chat/Completions",
            "/v1/completions",
            "/backend-api/codex/responses",
            "/v1beta/models/gemini-pro:generateContent",
            "/v1beta/models/gemini-pro:streamGenerateContent?alt=sse",
        ] {
            assert!(model_path(path), "{path}");
        }
        for path in [
            "",
            "/",
            "/v1/messages/batches",
            "/v1/models",
            "/search?next=/v1/messages",
            "/v1/embeddings#/messages",
        ] {
            assert!(!model_path(path), "{path}");
        }
    }

    #[test]
    fn a_provider_is_its_host_or_a_model_path_with_a_models_reply() {
        let model = [json!({"object": "chat.completion", "choices": []})];
        let mail = [json!({"value": [{"subject": "Quarterly numbers"}]})];
        assert!(model_provider("api.anthropic.com", "/anything", &[]));
        assert!(model_provider("api.anthropic.com", "/anything", &mail));
        assert!(model_provider(
            "llm.local:8080",
            "/v1/chat/completions",
            &model
        ));
        // Mail is served from a path that ends as a model API's does.
        assert!(!model_provider(
            "graph.microsoft.com",
            "/v1.0/me/messages",
            &mail
        ));
        assert!(!model_provider("llm.local", "/v1/chat/completions", &[]));
        // A model's reply from another path is not enough either.
        assert!(!model_provider("llm.local", "/v1/generate", &model));
    }

    #[test]
    fn a_model_request_has_a_model_and_messages_or_an_input() {
        for body in [
            json!({"model": "m", "messages": []}),
            json!({"model": "m", "input": "hello"}),
            json!({"model": "m", "input": [], "stream": true}),
            // The members are asked for, not what they hold: RailDash's test.
            json!({"model": null, "messages": null}),
        ] {
            assert!(model_request(Some(&body)), "{body}");
        }
        for body in [
            json!({}),
            json!({"model": "m"}),
            json!({"messages": []}),
            json!({"input": "hello"}),
            json!({"model": "m", "prompt": "hello"}),
            json!({"params": {"model": "m", "messages": []}}),
            json!([{"model": "m", "messages": []}]),
            json!(null),
        ] {
            assert!(!model_request(Some(&body)), "{body}");
        }
        assert!(!model_request(None));
    }

    #[test]
    fn a_cut_request_is_a_model_request_by_the_names_left_in_its_text() {
        for text in [
            r#"{"model":"m","messages":[{"role":"user","content":"a long hist"#,
            r#"{"input":[{"role":"user","content":"a long hist"}],"model":"m","stre"#,
            r#"{ "model" : "m", "messages" : ["#,
        ] {
            assert!(model_request(Some(&json!({ "raw": text }))), "{text}");
            assert!(model_request(Some(&json!(text))), "{text}");
        }
        for text in [
            "",
            // No `{` in front: an event stream, a form, an array.
            r#"data: {"model":"m","messages":[]}"#,
            r#"[{"model":"m","messages":[]}]"#,
            r#" {"model":"m","messages":["#,
            "model=m&messages=hello",
            // One of the two names is missing, or stands without its quotes.
            r#"{"model":"m","prompt":"a long prom"#,
            r#"{"messages":[{"role":"user","content":"a long hist"#,
            r#"{"note":"the model reads its messages and its input"#,
            r#"{"model":"m","note":"it reads its messages and its input"#,
            r#"{"note":"which model","messages":[{"role":"user","content":"a lo"#,
            r#"{"models":["m"],"messages_sent":3,"inputs":["#,
        ] {
            assert!(!model_request(Some(&json!({ "raw": text }))), "{text}");
        }
    }

    #[test]
    fn a_body_carries_a_conversation_in_messages_an_input_or_contents() {
        for body in [
            json!({"messages": []}),
            json!({"input": "hello"}),
            json!({"contents": [{"role": "user", "parts": [{"text": "hello"}]}]}),
            json!({"anthropic_version": "vertex-2023-10-16", "messages": [], "max_tokens": 8}),
            // With a `model` too: a model request is one of these.
            json!({"model": "m", "messages": []}),
            // The members are asked for, not what they hold.
            json!({"messages": null}),
        ] {
            assert!(conversation_body(Some(&body)), "{body}");
        }
        for body in [
            json!({}),
            json!({"model": "m"}),
            json!({"prompt": "hello"}),
            json!({"content": "hello"}),
            json!({"message": "hello", "inputs": [], "Messages": []}),
            // Mail, as Microsoft Graph takes one at `/me/messages`.
            json!({"subject": "s", "body": {"content": "hello"}, "toRecipients": []}),
            // One level down, or in a list.
            json!({"params": {"messages": []}}),
            json!([{"messages": []}]),
            json!(null),
        ] {
            assert!(!conversation_body(Some(&body)), "{body}");
        }
        assert!(!conversation_body(None));
    }

    #[test]
    fn a_cut_body_carries_a_conversation_by_a_name_left_in_its_text() {
        for text in [
            // `model` stood past the cut.
            r#"{"messages":[{"role":"user","content":"a long hist"#,
            r#"{"max_tokens":1024,"input":[{"role":"user","content":"a long hist"#,
            r#"{ "contents" : [{"parts":[{"text":"a long hist"#,
            r#"{"model":"m","messages":["#,
        ] {
            assert!(conversation_body(Some(&json!({ "raw": text }))), "{text}");
            assert!(conversation_body(Some(&json!(text))), "{text}");
        }
        for text in [
            "",
            // No `{` in front: an event stream, a form, an array.
            r#"data: {"messages":[]}"#,
            r#"[{"messages":[]}]"#,
            r#" {"messages":["#,
            "messages=hello&input=hello",
            // No name, or a name without its quotes, or inside a string,
            // where its quotes are escaped.
            r#"{"model":"m","prompt":"a long prom"#,
            r#"{"note":"it reads its messages, its input and its contents"#,
            r#"{"note":"the \"messages\" member","text":"a long te"#,
            r#"{"messages_sent":3,"inputs":[],"content":"a lo"#,
        ] {
            assert!(!conversation_body(Some(&json!({ "raw": text }))), "{text}");
        }
    }

    #[test]
    fn documents_are_the_parsed_body_its_text_parsed_or_its_event_lines() {
        let parsed = json!({"id": 1});
        assert_eq!(body_documents(Some(&parsed)), vec![parsed.clone()]);
        assert_eq!(
            body_documents(Some(&json!({"raw": "[{\"id\": 1}]"}))),
            vec![json!([{"id": 1}])]
        );
        assert_eq!(
            body_documents(Some(&json!({
                "raw": "event: a\ndata: {\"id\": 1}\n\ndata: [DONE]\ndata:{\"id\": 2}\n"
            }))),
            vec![json!({"id": 1}), json!({"id": 2})]
        );
        for nothing in [json!({"raw": "plain text"}), json!({"raw": "7"}), json!(7)] {
            assert!(body_documents(Some(&nothing)).is_empty(), "{nothing}");
        }
        assert!(body_documents(None).is_empty());
    }
}
