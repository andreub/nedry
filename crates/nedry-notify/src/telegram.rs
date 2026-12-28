//! Telegram, through the Bot API. The bot only sends; its token cannot approve anything.

use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::channel::{Channel, Endpoint, Message, SendError, Site};

#[derive(Deserialize)]
pub struct Config {
    chat_id: i64,
    /// Topic of a group.
    #[serde(default)]
    thread_id: Option<i64>,
    secret_file: String,
    /// Another Bot API server.
    #[serde(default = "official")]
    api: String,
}

fn official() -> String {
    "https://api.telegram.org".into()
}

pub struct Telegram {
    config: Config,
    api: Endpoint,
    token: String,
}

impl Telegram {
    pub fn new(config: Config, secret: impl Fn(&str) -> Result<String, String>, site: &Site) -> Result<Self, String> {
        let token = secret(&config.secret_file)?;
        if token.is_empty() || !token.chars().all(|c| c.is_ascii_alphanumeric() || ":_-".contains(c)) {
            return Err("the token does not look like one from Telegram".into());
        }
        let api = Endpoint::new(&config.api, None, site)?;
        Ok(Telegram { config, api, token })
    }

    /// The path holds the token, so it never appears in an error.
    fn call(&mut self, method: &str, body: &Value) -> Result<Value, SendError> {
        let path = format!("{}/bot{}/{method}", self.api.path.trim_end_matches('/'), self.token);
        let answer = self.api.post(&path, body)?;
        let value: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
        if answer.status == 200 && value.get("ok") == Some(&Value::Bool(true)) {
            return Ok(value);
        }
        let why = value.get("description").and_then(Value::as_str).unwrap_or("no explanation");
        let why = format!("Telegram answered {}: {why}", answer.status);
        Err(match answer.status {
            429 => {
                let after = value.pointer("/parameters/retry_after").and_then(Value::as_u64);
                SendError::Temporary(why, after.map(Duration::from_secs))
            }
            500.. => SendError::Temporary(why, None),
            _ => SendError::Permanent(why),
        })
    }

    fn body(&self, message: &Message) -> Value {
        // No preview: otherwise Telegram's servers would try to open the link.
        let mut body = json!({
            "chat_id": self.config.chat_id,
            "text": message.text,
            "link_preview_options": { "is_disabled": true },
        });
        if let (Some(label), Some(map)) = (message.button, body.as_object_mut()) {
            let button = json!({ "text": label, "url": message.event.approve_url });
            map.insert("reply_markup".into(), json!({ "inline_keyboard": [[button]] }));
        }
        body
    }
}

impl Channel for Telegram {
    fn send(&mut self, message: &Message) -> Result<Option<String>, SendError> {
        let mut body = self.body(message);
        if let (Some(topic), Some(map)) = (self.config.thread_id, body.as_object_mut()) {
            map.insert("message_thread_id".into(), topic.into());
        }
        let answer = self.call("sendMessage", &body)?;
        Ok(answer.pointer("/result/message_id").map(Value::to_string))
    }

    /// Without the button, which goes away with the edit.
    fn update(&mut self, reference: &str, message: &Message) -> Result<(), SendError> {
        let mut body = self.body(message);
        if let (Ok(id), Some(map)) = (reference.parse::<i64>(), body.as_object_mut()) {
            map.insert("message_id".into(), id.into());
        }
        self.call("editMessageText", &body).map(|_| ())
    }
}
