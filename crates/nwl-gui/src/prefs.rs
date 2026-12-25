//! Small choices the app remembers (theme, text size, sorting): one file each
//! next to the notification settings on the desktop, local storage in the
//! browser.

/// The saved value of `key`, if any.
pub fn load(key: &str) -> Option<String> {
    if cfg!(test) {
        return None;
    }
    #[cfg(target_arch = "wasm32")]
    let value = web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(&format!("nattowok-{key}")).ok().flatten());
    #[cfg(not(target_arch = "wasm32"))]
    let value = crate::notify::config_dir().and_then(|d| std::fs::read_to_string(d.join(key)).ok());
    value.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// Remembers `value` for `key`.
pub fn save(key: &str, value: &str) -> Result<(), String> {
    if cfg!(test) {
        return Ok(());
    }
    #[cfg(target_arch = "wasm32")]
    {
        let storage = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .ok_or("the browser has no local storage")?;
        storage.set_item(&format!("nattowok-{key}"), value).map_err(|e| format!("saving the {key}: {e:?}"))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let dir = crate::notify::config_dir().ok_or("no configuration directory")?;
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        std::fs::write(dir.join(key), value).map_err(|e| format!("saving the {key}: {e}"))
    }
}
