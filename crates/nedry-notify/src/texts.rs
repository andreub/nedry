//! The messages, in English and Spanish. An event has no command, so no text can show it.

use nedry_core::{Event, EventKind};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    En,
    Es,
}

pub fn button(language: Language) -> &'static str {
    match language {
        Language::En => "Review",
        Language::Es => "Revisar",
    }
}

/// How long there is to answer, as somebody would say it.
fn left(language: Language, seconds: u64) -> String {
    let (number, one, many) = match (language, seconds) {
        (Language::En, ..5400) => (seconds.div_ceil(60), "minute", "minutes"),
        (Language::Es, ..5400) => (seconds.div_ceil(60), "minuto", "minutos"),
        (Language::En, _) => (seconds.saturating_add(1800) / 3600, "hour", "hours"),
        (Language::Es, _) => (seconds.saturating_add(1800) / 3600, "hora", "horas"),
    };
    format!("{number} {}", if number == 1 { one } else { many })
}

pub fn text(language: Language, event: &Event, now: u64) -> String {
    use EventKind::*;
    let Event { host, code, .. } = event;
    let (icon, what) = match language {
        Language::En => match event.kind {
            Pending => ("🔐", "asks for permission."),
            Running => ("▶️", "approved, it is running."),
            Done => ("✅", "done."),
            Failed => ("❌", "it ended with an error."),
            Denied => ("🚫", "denied or cancelled. Nothing ran."),
            Expired => ("⌛️", "expired. Nothing ran."),
            Rejected => ("⚠️", "an approval arrived that is not valid. Nothing ran. If you did not expect it, check the hub."),
            Test => ("👋", "test of Nedry. Notifications work."),
        },
        Language::Es => match event.kind {
            Pending => ("🔐", "pide permiso."),
            Running => ("▶️", "aprobada, se está ejecutando."),
            Done => ("✅", "hecho."),
            Failed => ("❌", "ha terminado con un error."),
            Denied => ("🚫", "rechazada o cancelada. No se ha ejecutado nada."),
            Expired => ("⌛️", "caducada. No se ha ejecutado nada."),
            Rejected => {
                ("⚠️", "ha llegado una aprobación que no es válida. No se ha ejecutado nada. Si no lo esperabas, revisa el hub.")
            }
            Test => ("👋", "prueba de Nedry. Los avisos funcionan."),
        },
    };
    if event.kind == Test {
        return format!("{icon} {host}: {what}");
    }
    let label = match language {
        Language::En => "Code",
        Language::Es => "Código",
    };
    let time = left(language, event.expires_at.saturating_sub(now));
    let expires = match (event.kind, language) {
        (Pending, Language::En) => format!(" It expires in {time}."),
        (Pending, Language::Es) => format!(" Caduca en {time}."),
        _ => String::new(),
    };
    format!("{icon} {host}: {what}{expires}\n{label} {code}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_says_how_long_there_is() {
        for (seconds, en, es) in [
            (300, "5 minutes", "5 minutos"),
            (299, "5 minutes", "5 minutos"),
            (60, "1 minute", "1 minuto"),
            (0, "0 minutes", "0 minutos"),
            (7200, "2 hours", "2 horas"),
            (86_399, "24 hours", "24 horas"),
        ] {
            assert_eq!((left(Language::En, seconds).as_str(), left(Language::Es, seconds).as_str()), (en, es));
        }
    }
}
