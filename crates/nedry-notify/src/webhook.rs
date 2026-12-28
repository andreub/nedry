//! Posts the event as JSON to any address, with a ready-made text in the language of the channel.

use serde::Deserialize;

use crate::channel::{Channel, Endpoint, Message, SendError, Site};

#[derive(Deserialize)]
pub struct Config {
    url: String,
    /// Sent as `Authorization: Bearer`.
    #[serde(default)]
    secret_file: Option<String>,
}

pub struct Webhook(Endpoint);

impl Webhook {
    pub fn new(config: Config, secret: impl Fn(&str) -> Result<String, String>, site: &Site) -> Result<Self, String> {
        let token = config.secret_file.as_deref().map(secret).transpose()?;
        if token.as_ref().is_some_and(|t| t.is_empty() || !t.chars().all(|c| c.is_ascii_graphic())) {
            return Err("the secret has characters that are not allowed".into());
        }
        Ok(Webhook(Endpoint::new(&config.url, token, site)?))
    }
}

impl Channel for Webhook {
    fn send(&mut self, message: &Message) -> Result<Option<String>, SendError> {
        let body = serde_json::json!({ "event": message.event, "text": message.text });
        let path = if self.0.path.is_empty() { "/".to_owned() } else { self.0.path.clone() };
        let status = self.0.post(&path, &body)?.status;
        let why = format!("the webhook answered {status}");
        match status {
            200..=299 => Ok(None),
            429 | 500.. => Err(SendError::Temporary(why, None)),
            _ => Err(SendError::Permanent(why)),
        }
    }
}
