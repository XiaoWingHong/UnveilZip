use crate::models::UiMessage;
use serde_json::Value;
use std::sync::OnceLock;

const I18N_JSON: &str = include_str!("../assets/i18n.json");

static CATALOG: OnceLock<Value> = OnceLock::new();

pub fn translations() -> &'static Value {
    CATALOG.get_or_init(|| serde_json::from_str(I18N_JSON).expect("valid embedded i18n.json"))
}

pub fn locale_from_lcid(lcid: u32) -> &'static str {
    let lang_id = lcid & 0xFFFF;
    match lang_id {
        0x0404 | 0x0C04 | 0x1404 | 0x7C04 => "zh_TW",
        0x0004 | 0x0804 | 0x1004 | 0x7804 => "zh_CN",
        _ => {
            let primary = lang_id & 0x03FF;
            let sub = (lang_id >> 10) & 0x003F;
            if primary == 0x04 {
                if matches!(sub, 1 | 3 | 5) {
                    "zh_TW"
                } else {
                    "zh_CN"
                }
            } else {
                "en_US"
            }
        }
    }
}

pub fn normalize_locale(raw: &str) -> &'static str {
    let cleaned = raw
        .trim()
        .split('.')
        .next()
        .unwrap_or("")
        .split('@')
        .next()
        .unwrap_or("")
        .to_lowercase()
        .replace('_', "-");
    if cleaned.starts_with("zh") {
        if cleaned.contains("hant")
            || cleaned.contains("-tw")
            || cleaned.contains("-hk")
            || cleaned.contains("-mo")
        {
            return "zh_TW";
        }
        return "zh_CN";
    }
    "en_US"
}

pub fn detect_system_locale() -> &'static str {
    if let Some(lcid) = crate::win32::get_windows_ui_lcid() {
        return locale_from_lcid(lcid);
    }
    for key in ["LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"] {
        if let Ok(val) = std::env::var(key) {
            let first = val.split(':').next().unwrap_or("").trim();
            if !first.is_empty()
                && !first.eq_ignore_ascii_case("C")
                && !first.eq_ignore_ascii_case("POSIX")
            {
                return normalize_locale(first);
            }
        }
    }
    "en_US"
}

pub fn resolve_locale(pref: &str) -> String {
    match pref {
        "en_US" | "zh_CN" | "zh_TW" => pref.to_string(),
        _ => detect_system_locale().to_string(),
    }
}

fn lookup(locale: &str, key: &str) -> Option<String> {
    translations()
        .get(locale)
        .and_then(|loc| loc.get(key))
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

pub fn t(locale: &str, key: &str) -> String {
    let loc = match locale {
        "en_US" | "zh_CN" | "zh_TW" => locale,
        _ => "en_US",
    };
    lookup(loc, key)
        .or_else(|| lookup("en_US", key))
        .unwrap_or_else(|| key.to_string())
}

pub fn render_msg(locale: &str, msg: &UiMessage) -> String {
    let mut text = t(locale, &msg.key);
    for (key, value) in &msg.vars {
        text = text.replace(&format!("{{{key}}}"), value);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::render_msg;
    use crate::models::ui_msg;

    #[test]
    fn render_msg_substitutes_placeholders() {
        let msg = ui_msg("dialog.shellFiles").var("done", 2).var("total", 5);
        assert_eq!(render_msg("en_US", &msg), "2 of 5 files");
        assert_eq!(render_msg("zh_CN", &msg), "2 / 5 个文件");
        assert_eq!(render_msg("zh_TW", &msg), "2 / 5 個檔案");
    }
}
