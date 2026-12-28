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

pub fn text(language: Language, event: &Event) -> String {
    use EventKind::*;
    let Event { host, code, .. } = event;
    let (icon, what) = match language {
        Language::En => match event.kind {
            Pending => ("🔐", "asks for permission. It expires in 5 minutes."),
            Running => ("▶️", "approved, it is running."),
            Done => ("✅", "done."),
            Failed => ("❌", "it ran and failed."),
            Denied => ("🚫", "denied or cancelled. Nothing ran."),
            Expired => ("⌛️", "expired. Nothing ran."),
            Rejected => ("⚠️", "an approval arrived that is not valid. Nothing ran. If you did not expect it, check the hub."),
            Test => ("👋", "test of Nedry. Notifications work."),
        },
        Language::Es => match event.kind {
            Pending => ("🔐", "pide permiso. Caduca en 5 minutos."),
            Running => ("▶️", "aprobada, se está ejecutando."),
            Done => ("✅", "hecho."),
            Failed => ("❌", "se ejecutó y falló."),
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
    format!("{icon} {host}: {what}\n{label} {code}")
}
