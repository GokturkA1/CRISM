//! Offline international, language, keyboard preload, and time-zone settings manager.
//!
//! Reference: `specs_26H2/05_offline_servicing_features_drivers_appx.md` §6.

use crism_types::{HiveHandle, HiveStore, RegValue, Result};

/// `SYSTEM\ControlSet001\Control\Nls\Language`.
pub const NLS_LANGUAGE_KEY: &str = r"ControlSet001\Control\Nls\Language";
/// `SYSTEM\ControlSet001\Control\TimeZoneInformation`.
pub const TIME_ZONE_KEY: &str = r"ControlSet001\Control\TimeZoneInformation";
/// `DEFAULT\Control Panel\International`.
pub const DEFAULT_INTL_KEY: &str = r"Control Panel\International";
/// `DEFAULT\Keyboard Layout\Preload`.
pub const DEFAULT_KEYBOARD_PRELOAD_KEY: &str = r"Keyboard Layout\Preload";

/// Snapshot of offline international configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IntlSettings {
    /// System locale (`Nls\Language\Default`).
    pub sys_locale: Option<String>,
    /// Install UI language (`Nls\Language\InstallLanguage`).
    pub ui_language: Option<String>,
    /// Fallback UI language (`Nls\Language\InstallLanguageFallback`).
    pub ui_language_fallback: Option<String>,
    /// Time zone key name (`TimeZoneInformation\TimeZoneKeyName`).
    pub time_zone: Option<String>,
    /// User locale (`DEFAULT\Control Panel\International\LocaleName`).
    pub user_locale: Option<String>,
    /// Ordered input locale / keyboard preload entries (`DEFAULT\Keyboard Layout\Preload`).
    pub input_locales: Vec<String>,
}

/// Manages offline international settings via `SYSTEM` and `DEFAULT` hives.
#[derive(Debug, Default, Clone, Copy)]
pub struct IntlManager;

impl IntlManager {
    /// Reads all tracked international settings from `SYSTEM` and `DEFAULT` hives.
    pub fn get_intl(
        store: &dyn HiveStore,
        system_hive: HiveHandle,
        default_hive: HiveHandle,
    ) -> Result<IntlSettings> {
        let sys_locale = get_sz(store, system_hive, NLS_LANGUAGE_KEY, "Default")?;
        let ui_language = get_sz(store, system_hive, NLS_LANGUAGE_KEY, "InstallLanguage")?;
        let ui_language_fallback = get_sz(
            store,
            system_hive,
            NLS_LANGUAGE_KEY,
            "InstallLanguageFallback",
        )?;
        let time_zone = get_sz(store, system_hive, TIME_ZONE_KEY, "TimeZoneKeyName")?;
        let user_locale = get_sz(store, default_hive, DEFAULT_INTL_KEY, "LocaleName")?;

        let mut input_locales = Vec::new();
        if let Ok(names) = store.enum_values(default_hive, DEFAULT_KEYBOARD_PRELOAD_KEY) {
            let mut indexed: Vec<(u32, String)> = Vec::new();
            for n in names {
                if let Ok(idx) = n.parse::<u32>() {
                    if let Some(val) =
                        get_sz(store, default_hive, DEFAULT_KEYBOARD_PRELOAD_KEY, &n)?
                    {
                        indexed.push((idx, val));
                    }
                }
            }
            indexed.sort_by_key(|(i, _)| *i);
            input_locales = indexed.into_iter().map(|(_, v)| v).collect();
        }

        Ok(IntlSettings {
            sys_locale,
            ui_language,
            ui_language_fallback,
            time_zone,
            user_locale,
            input_locales,
        })
    }

    /// Sets system locale, UI language, user locale, and primary input locale together.
    pub fn set_all_intl(
        store: &mut dyn HiveStore,
        system_hive: HiveHandle,
        default_hive: HiveHandle,
        locale: &str,
    ) -> Result<()> {
        Self::set_sys_locale(store, system_hive, locale)?;
        Self::set_ui_lang(store, system_hive, locale)?;
        Self::set_user_locale(store, default_hive, locale)?;
        Self::set_input_locale(store, default_hive, &[locale])
    }

    /// Sets `InstallLanguage`.
    pub fn set_ui_lang(
        store: &mut dyn HiveStore,
        system_hive: HiveHandle,
        lang: &str,
    ) -> Result<()> {
        store.set_value(
            system_hive,
            NLS_LANGUAGE_KEY,
            "InstallLanguage",
            RegValue::String(lang.to_string()),
        )
    }

    /// Sets `InstallLanguageFallback`.
    pub fn set_ui_lang_fallback(
        store: &mut dyn HiveStore,
        system_hive: HiveHandle,
        fallback: &str,
    ) -> Result<()> {
        store.set_value(
            system_hive,
            NLS_LANGUAGE_KEY,
            "InstallLanguageFallback",
            RegValue::String(fallback.to_string()),
        )
    }

    /// Sets system locale (`Nls\Language\Default`).
    pub fn set_sys_locale(
        store: &mut dyn HiveStore,
        system_hive: HiveHandle,
        locale: &str,
    ) -> Result<()> {
        store.set_value(
            system_hive,
            NLS_LANGUAGE_KEY,
            "Default",
            RegValue::String(locale.to_string()),
        )
    }

    /// Sets user locale (`DEFAULT\Control Panel\International\LocaleName`).
    pub fn set_user_locale(
        store: &mut dyn HiveStore,
        default_hive: HiveHandle,
        locale: &str,
    ) -> Result<()> {
        store.set_value(
            default_hive,
            DEFAULT_INTL_KEY,
            "LocaleName",
            RegValue::String(locale.to_string()),
        )
    }

    /// Replaces `DEFAULT\Keyboard Layout\Preload` entries (`"1"`, `"2"`, ...).
    pub fn set_input_locale(
        store: &mut dyn HiveStore,
        default_hive: HiveHandle,
        locales: &[&str],
    ) -> Result<()> {
        if let Ok(existing) = store.enum_values(default_hive, DEFAULT_KEYBOARD_PRELOAD_KEY) {
            for name in existing {
                let _ = store.delete_value(default_hive, DEFAULT_KEYBOARD_PRELOAD_KEY, &name);
            }
        }
        for (i, loc) in locales.iter().enumerate() {
            store.set_value(
                default_hive,
                DEFAULT_KEYBOARD_PRELOAD_KEY,
                &(i + 1).to_string(),
                RegValue::String((*loc).to_string()),
            )?;
        }
        Ok(())
    }

    /// Sets `TimeZoneInformation\TimeZoneKeyName`.
    pub fn set_time_zone(
        store: &mut dyn HiveStore,
        system_hive: HiveHandle,
        tz_key_name: &str,
    ) -> Result<()> {
        store.set_value(
            system_hive,
            TIME_ZONE_KEY,
            "TimeZoneKeyName",
            RegValue::String(tz_key_name.to_string()),
        )
    }

    /// Applies SKU-default international settings for `ui_lang`.
    pub fn set_sku_intl_defaults(
        store: &mut dyn HiveStore,
        system_hive: HiveHandle,
        default_hive: HiveHandle,
        ui_lang: &str,
    ) -> Result<()> {
        Self::set_all_intl(store, system_hive, default_hive, ui_lang)
    }
}

fn get_sz(
    store: &dyn HiveStore,
    hive: HiveHandle,
    key: &str,
    name: &str,
) -> Result<Option<String>> {
    match store.get_value(hive, key, name)? {
        Some(RegValue::String(s)) => Ok(Some(s)),
        _ => Ok(None),
    }
}
