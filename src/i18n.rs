use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::models::{TerminationStatusCode, WhitelistTier};

/// Supported internationalization languages (24 languages, aligned with the GUI client).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum Language {
    #[default]
    En,
    ZhHans,
    ZhHant,
    Ja,
    Ko,
    Fr,
    De,
    Es,
    Pt,
    It,
    Ru,
    Nl,
    Pl,
    Tr,
    Ar,
    Th,
    Vi,
    Id,
    Sv,
    Da,
    Nb,
    Fi,
    Cs,
    Uk,
}

impl Language {
    /// Returns all 24 supported languages in canonical order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::En,
            Self::ZhHans,
            Self::ZhHant,
            Self::Ja,
            Self::Ko,
            Self::Fr,
            Self::De,
            Self::Es,
            Self::Pt,
            Self::It,
            Self::Ru,
            Self::Nl,
            Self::Pl,
            Self::Tr,
            Self::Ar,
            Self::Th,
            Self::Vi,
            Self::Id,
            Self::Sv,
            Self::Da,
            Self::Nb,
            Self::Fi,
            Self::Cs,
            Self::Uk,
        ]
    }

    /// Strict zero-allocation BCP-47 / POSIX locale parser.
    ///
    /// Parses subtag boundaries (`-`, `_`, `.`, `@`) so unrelated words such as
    /// `"default"`, `"none"`, `"true"`, or `"auto"` return `None` instead of
    /// falsely matching 2-letter language prefixes.
    #[must_use]
    pub fn parse_locale(s: &str) -> Option<Self> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return None;
        }

        // Normalize up to 32 ASCII bytes onto the stack, stopping at encoding/modifier suffixes.
        let mut buf = [0u8; 32];
        let mut len = 0usize;
        for &b in trimmed.as_bytes() {
            if b == b'.' || b == b'@' {
                break;
            }
            if len >= buf.len() {
                break;
            }
            buf[len] = if b == b'_' {
                b'-'
            } else {
                b.to_ascii_lowercase()
            };
            len += 1;
        }
        let normalized = &buf[..len];
        if normalized.is_empty() {
            return None;
        }

        let mut parts = normalized.split(|&b| b == b'-').filter(|p| !p.is_empty());
        let primary = parts.next()?;

        match primary {
            b"en" => Some(Self::En),
            b"zh" => {
                let is_traditional =
                    parts.any(|sub| matches!(sub, b"hant" | b"tw" | b"hk" | b"mo" | b"cht"));
                Some(if is_traditional {
                    Self::ZhHant
                } else {
                    Self::ZhHans
                })
            }
            b"ja" | b"jp" => Some(Self::Ja),
            b"ko" | b"kr" => Some(Self::Ko),
            b"fr" => Some(Self::Fr),
            b"de" => Some(Self::De),
            b"es" => Some(Self::Es),
            b"pt" => Some(Self::Pt),
            b"it" => Some(Self::It),
            b"ru" => Some(Self::Ru),
            b"nl" => Some(Self::Nl),
            b"pl" => Some(Self::Pl),
            b"tr" => Some(Self::Tr),
            b"ar" => Some(Self::Ar),
            b"th" => Some(Self::Th),
            b"vi" => Some(Self::Vi),
            b"id" | b"in" => Some(Self::Id),
            b"sv" => Some(Self::Sv),
            b"da" => Some(Self::Da),
            b"nb" | b"no" | b"nn" => Some(Self::Nb),
            b"fi" => Some(Self::Fi),
            b"cs" | b"cz" => Some(Self::Cs),
            b"uk" | b"ua" => Some(Self::Uk),
            _ => None,
        }
    }

    /// Parses a locale string (e.g., `"zh-CN"`, `"en_US.UTF-8"`, `"ja"`, `"zh-Hant"`),
    /// defaulting to [`Language::En`] when unrecognized.
    #[must_use]
    pub fn from_locale_str(s: &str) -> Self {
        Self::parse_locale(s).unwrap_or(Self::En)
    }

    /// Resolves language preference from explicit environment variable values
    /// (`LC_ALL`, `LC_MESSAGES`, `LANG`, `LANGUAGE`) without touching global state.
    #[must_use]
    pub fn detect_from_env_values<'a, I>(values: I) -> Option<Self>
    where
        I: IntoIterator<Item = &'a str>,
    {
        for raw in values {
            for candidate in raw.split(':') {
                let trimmed = candidate.trim();
                if trimmed.is_empty()
                    || trimmed.eq_ignore_ascii_case("C")
                    || trimmed.eq_ignore_ascii_case("POSIX")
                    || trimmed.eq_ignore_ascii_case("C.UTF-8")
                    || trimmed.eq_ignore_ascii_case("C.utf8")
                {
                    continue;
                }
                if let Some(lang) = Self::parse_locale(trimmed) {
                    return Some(lang);
                }
            }
        }
        None
    }

    /// Detects the active system/terminal language preference.
    ///
    /// Precedence:
    /// 1. Terminal locale environment variables (`LC_ALL`, `LC_MESSAGES`, `LANG`, `LANGUAGE`)
    /// 2. macOS native `NSLocale.preferredLanguages` via Foundation (zero subprocess overhead)
    /// 3. Fallback to [`Language::En`]
    #[must_use]
    pub fn detect_system() -> Self {
        static CACHED_LANG: OnceLock<Language> = OnceLock::new();
        *CACHED_LANG.get_or_init(|| {
            let env_vals: Vec<String> = ["LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"]
                .into_iter()
                .filter_map(|key| std::env::var(key).ok())
                .collect();
            if let Some(lang) = Self::detect_from_env_values(env_vals.iter().map(String::as_str)) {
                return lang;
            }

            #[cfg(target_os = "macos")]
            if let Some(lang) = Self::detect_macos_preferred_language() {
                return lang;
            }

            Self::En
        })
    }

    #[cfg(target_os = "macos")]
    fn detect_macos_preferred_language() -> Option<Self> {
        use objc2::rc::autoreleasepool;
        use objc2_foundation::NSLocale;

        autoreleasepool(|_| {
            let preferred = NSLocale::preferredLanguages();
            for entry in &preferred {
                let text = entry.to_string();
                if let Some(lang) = Self::parse_locale(&text) {
                    return Some(lang);
                }
            }
            None
        })
    }

    /// Returns the canonical BCP-47 language code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::En => "en",
            Self::ZhHans => "zh-Hans",
            Self::ZhHant => "zh-Hant",
            Self::Ja => "ja",
            Self::Ko => "ko",
            Self::Fr => "fr",
            Self::De => "de",
            Self::Es => "es",
            Self::Pt => "pt",
            Self::It => "it",
            Self::Ru => "ru",
            Self::Nl => "nl",
            Self::Pl => "pl",
            Self::Tr => "tr",
            Self::Ar => "ar",
            Self::Th => "th",
            Self::Vi => "vi",
            Self::Id => "id",
            Self::Sv => "sv",
            Self::Da => "da",
            Self::Nb => "nb",
            Self::Fi => "fi",
            Self::Cs => "cs",
            Self::Uk => "uk",
        }
    }
}

impl WhitelistTier {
    /// Default Chinese display label (kept for backwards compatibility).
    #[must_use]
    pub fn label(&self) -> &'static str {
        self.localized_label(Language::ZhHans)
    }

    /// Language-independent machine-readable identifier (e.g., `"l1_core_os"`).
    #[must_use]
    pub const fn identifier(&self) -> &'static str {
        match self {
            Self::L1CoreOs => "l1_core_os",
            Self::L2ContextShell => "l2_context_shell",
            Self::L3PersistentUtilities => "l3_persistent_utilities",
            Self::L4UserConfig => "l4_user_config",
            Self::L4CliOverride => "l4_cli_override",
        }
    }

    /// Short tier badge code (`"L1"`, `"L2"`, `"L3"`, `"L4"`, `"CLI"`).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::L1CoreOs => "L1",
            Self::L2ContextShell => "L2",
            Self::L3PersistentUtilities => "L3",
            Self::L4UserConfig => "L4",
            Self::L4CliOverride => "CLI",
        }
    }

    /// Returns the localized display label across all 24 supported languages.
    #[must_use]
    pub const fn localized_label(&self, lang: Language) -> &'static str {
        match self {
            Self::L1CoreOs => match lang {
                Language::ZhHans => "L1:系统核心",
                Language::ZhHant => "L1:系統核心",
                Language::Ja => "L1:システムコア",
                Language::Ko => "L1:시스템 코어",
                Language::Fr => "L1:Cœur système",
                Language::De => "L1:Systemkern",
                Language::Es => "L1:Núcleo del sistema",
                Language::Pt => "L1:Núcleo do sistema",
                Language::It => "L1:Core di sistema",
                Language::Ru => "L1:Ядро системы",
                Language::Nl => "L1:Systeemkern",
                Language::Pl => "L1:Rdzeń systemu",
                Language::Tr => "L1:Sistem Çekirdeği",
                Language::Ar => "L1:نواة النظام",
                Language::Th => "L1:แกนระบบ",
                Language::Vi => "L1:Cốt lõi hệ thống",
                Language::Id => "L1:Inti Sistem",
                Language::Sv => "L1:Systemkärna",
                Language::Da => "L1:Systemkerne",
                Language::Nb => "L1:Systemkjerne",
                Language::Fi => "L1:Järjestelmäydin",
                Language::Cs => "L1:Jádro systému",
                Language::Uk => "L1:Ядро системи",
                Language::En => "L1: Core OS",
            },
            Self::L2ContextShell => match lang {
                Language::ZhHans => "L2:会话终端",
                Language::ZhHant => "L2:工作階段終端",
                Language::Ja => "L2:セッション端末",
                Language::Ko => "L2:세션 터미널",
                Language::Fr => "L2:Terminal de session",
                Language::De => "L2:Sitzungs-Shell",
                Language::Es => "L2:Terminal de sesión",
                Language::Pt => "L2:Terminal de sessão",
                Language::It => "L2:Terminale di sessione",
                Language::Ru => "L2:Терминал сессии",
                Language::Nl => "L2:Context-shell",
                Language::Pl => "L2:Powłoka sesji",
                Language::Tr => "L2:Oturum Kabuğu",
                Language::Ar => "L2:صدفة الجلسة",
                Language::Th => "L2:เชลล์เซสชัน",
                Language::Vi => "L2:Phiên làm việc",
                Language::Id => "L2:Shell Konteks",
                Language::Sv => "L2:Kontextskal",
                Language::Da => "L2:Kontext-shell",
                Language::Nb => "L2:Kontekst-skall",
                Language::Fi => "L2:Kontekstikuori",
                Language::Cs => "L2:Kontextový shell",
                Language::Uk => "L2:Термінал сесії",
                Language::En => "L2: Context Shell",
            },
            Self::L3PersistentUtilities => match lang {
                Language::ZhHans => "L3:常驻设施",
                Language::ZhHant => "L3:常駐設施",
                Language::Ja => "L3:常駐ユーティリティ",
                Language::Ko => "L3:상주 유틸리티",
                Language::Fr => "L3:Utilitaires résidents",
                Language::De => "L3:Dienstprogramme",
                Language::Es => "L3:Utilidades residentes",
                Language::Pt => "L3:Utilitários residentes",
                Language::It => "L3:Utilità residenti",
                Language::Ru => "L3:Системные утилиты",
                Language::Nl => "L3:Permanente tools",
                Language::Pl => "L3:Narzędzia rezydentne",
                Language::Tr => "L3:Yerleşik Araçlar",
                Language::Ar => "L3:الأدوات الدائمة",
                Language::Th => "L3:ยูทิลิตี้ประจำ",
                Language::Vi => "L3:Tiện ích thường trú",
                Language::Id => "L3:Utilitas Residen",
                Language::Sv => "L3:Residenta verktyg",
                Language::Da => "L3:Permanente hjælpeprogrammer",
                Language::Nb => "L3:Faste verktøy",
                Language::Fi => "L3:Pysyvät apuohjelmat",
                Language::Cs => "L3:Rezidentní nástroje",
                Language::Uk => "L3:Системні утиліти",
                Language::En => "L3: Persistent Utilities",
            },
            Self::L4UserConfig => match lang {
                Language::ZhHans => "L4:用户配置",
                Language::ZhHant => "L4:使用者設定",
                Language::Ja => "L4:ユーザー設定",
                Language::Ko => "L4:사용자 설정",
                Language::Fr => "L4:Config utilisateur",
                Language::De => "L4:Benutzerkonfig",
                Language::Es => "L4:Config. de usuario",
                Language::Pt => "L4:Config. do usuário",
                Language::It => "L4:Config. utente",
                Language::Ru => "L4:Пользовательская",
                Language::Nl => "L4:Gebruikersconfig",
                Language::Pl => "L4:Konfiguracja użytkownika",
                Language::Tr => "L4:Kullanıcı Yapılandırması",
                Language::Ar => "L4:تكوين المستخدم",
                Language::Th => "L4:การกำหนดค่าผู้ใช้",
                Language::Vi => "L4:Cấu hình người dùng",
                Language::Id => "L4:Konfigurasi Pengguna",
                Language::Sv => "L4:Användarkonfig",
                Language::Da => "L4:Brugerkonfiguration",
                Language::Nb => "L4:Brukerkonfig",
                Language::Fi => "L4:Käyttäjäasetukset",
                Language::Cs => "L4:Uživatelská konfigurace",
                Language::Uk => "L4:Конфігурація користувача",
                Language::En => "L4: User Config",
            },
            Self::L4CliOverride => match lang {
                Language::ZhHans => "L4:CLI保留",
                Language::ZhHant => "L4:CLI覆寫",
                Language::Ja => "L4:CLIオーバーライド",
                Language::Ko => "L4:CLI 재정의",
                Language::Fr => "L4:Surcharge CLI",
                Language::De => "L4:CLI-Überschreibung",
                Language::Es => "L4:Anulación de CLI",
                Language::Pt => "L4:Substituição de CLI",
                Language::It => "L4:Sovrascrittura CLI",
                Language::Ru => "L4:Параметр CLI",
                Language::Nl => "L4:CLI-overschrijving",
                Language::Pl => "L4:Nadpisanie CLI",
                Language::Tr => "L4:CLI Geçersiz Kılma",
                Language::Ar => "L4:تجاوز CLI",
                Language::Th => "L4:การแทนที่ CLI",
                Language::Vi => "L4:Ghi đè CLI",
                Language::Id => "L4:Penggantian CLI",
                Language::Sv => "L4:CLI-undantag",
                Language::Da => "L4:CLI-tilsidesættelse",
                Language::Nb => "L4:CLI-overstyring",
                Language::Fi => "L4:CLI-ohitus",
                Language::Cs => "L4:Přepsání CLI",
                Language::Uk => "L4:Перевизначення CLI",
                Language::En => "L4: CLI Override",
            },
        }
    }
}

impl TerminationStatusCode {
    /// Localized status description across all 24 supported languages.
    #[must_use]
    pub const fn localized_description(&self, lang: Language) -> &'static str {
        match self {
            Self::SuccessSigterm => match lang {
                Language::ZhHans => "标准终止成功 (SIGTERM)",
                Language::ZhHant => "標準結束成功 (SIGTERM)",
                Language::Ja => "正常終了 (SIGTERM)",
                Language::Ko => "정상 종료됨 (SIGTERM)",
                Language::Fr => "Arrêt gracieux réussi (SIGTERM)",
                Language::De => "Ordnungsgemäß beendet (SIGTERM)",
                Language::Es => "Finalizado correctamente (SIGTERM)",
                Language::Pt => "Encerrado normalmente (SIGTERM)",
                Language::It => "Terminato correttamente (SIGTERM)",
                Language::Ru => "Корректно завершено (SIGTERM)",
                Language::Nl => "Netjes afgesloten (SIGTERM)",
                Language::Pl => "Zakończono bezpiecznie (SIGTERM)",
                Language::Tr => "Düzgün sonlandırıldı (SIGTERM)",
                Language::Ar => "تم الإنهاء بسلاسة (SIGTERM)",
                Language::Th => "ยุติการทำงานอย่างปกติ (SIGTERM)",
                Language::Vi => "Đã kết thúc an toàn (SIGTERM)",
                Language::Id => "Dihentikan dengan aman (SIGTERM)",
                Language::Sv => "Avslutad kontrollerat (SIGTERM)",
                Language::Da => "Afsluttet korrekt (SIGTERM)",
                Language::Nb => "Avsluttet kontrollert (SIGTERM)",
                Language::Fi => "Lopetettu hallitusti (SIGTERM)",
                Language::Cs => "Korektně ukončeno (SIGTERM)",
                Language::Uk => "Коректно завершено (SIGTERM)",
                Language::En => "Terminated gracefully (SIGTERM)",
            },
            Self::SuccessSigkill => match lang {
                Language::ZhHans => "强制终止成功 (SIGKILL)",
                Language::ZhHant => "強制結束成功 (SIGKILL)",
                Language::Ja => "強制終了 (SIGKILL)",
                Language::Ko => "강제 종료됨 (SIGKILL)",
                Language::Fr => "Arrêt forcé réussi (SIGKILL)",
                Language::De => "Erzwungen beendet (SIGKILL)",
                Language::Es => "Finalizado forzosamente (SIGKILL)",
                Language::Pt => "Encerrado à força (SIGKILL)",
                Language::It => "Terminato forzatamente (SIGKILL)",
                Language::Ru => "Принудительно завершено (SIGKILL)",
                Language::Nl => "Geforceerd afgesloten (SIGKILL)",
                Language::Pl => "Wymuszono zakończenie (SIGKILL)",
                Language::Tr => "Zorla sonlandırıldı (SIGKILL)",
                Language::Ar => "تم الإنهاء القسري (SIGKILL)",
                Language::Th => "บังคับยุติการทำงานแล้ว (SIGKILL)",
                Language::Vi => "Đã buộc kết thúc (SIGKILL)",
                Language::Id => "Dihentikan paksa (SIGKILL)",
                Language::Sv => "Tvingat avslutad (SIGKILL)",
                Language::Da => "Tvunget afsluttet (SIGKILL)",
                Language::Nb => "Tvunget avsluttet (SIGKILL)",
                Language::Fi => "Lopetettu pakotetusti (SIGKILL)",
                Language::Cs => "Vynuceně ukončeno (SIGKILL)",
                Language::Uk => "Примусово завершено (SIGKILL)",
                Language::En => "Force terminated (SIGKILL)",
            },
            Self::SuccessAppKit => match lang {
                Language::ZhHans => "终止成功 (AppKit)",
                Language::ZhHant => "結束成功 (AppKit)",
                Language::Ja => "終了成功 (AppKit)",
                Language::Ko => "종료됨 (AppKit)",
                Language::Fr => "Fermé via AppKit",
                Language::De => "Über AppKit beendet",
                Language::Es => "Finalizado mediante AppKit",
                Language::Pt => "Encerrado via AppKit",
                Language::It => "Terminato tramite AppKit",
                Language::Ru => "Завершено через AppKit",
                Language::Nl => "Afgesloten via AppKit",
                Language::Pl => "Zakończono przez AppKit",
                Language::Tr => "AppKit ile sonlandırıldı",
                Language::Ar => "تم الإنهاء عبر AppKit",
                Language::Th => "ยุติการทำงานผ่าน AppKit แล้ว",
                Language::Vi => "Đã kết thúc qua AppKit",
                Language::Id => "Dihentikan melalui AppKit",
                Language::Sv => "Avslutad via AppKit",
                Language::Da => "Afsluttet via AppKit",
                Language::Nb => "Avsluttet via AppKit",
                Language::Fi => "Lopetettu AppKitin kautta",
                Language::Cs => "Ukončeno přes AppKit",
                Language::Uk => "Завершено через AppKit",
                Language::En => "Terminated via AppKit",
            },
            Self::SkippedCallerLineage => match lang {
                Language::ZhHans => "保护调用者会话链路，跳过终止",
                Language::ZhHant => "保護呼叫者工作階段連結，跳過結束",
                Language::Ja => "呼び出し元セッション保護のためスキップ",
                Language::Ko => "호출자 세션 보호로 건너뜀",
                Language::Fr => "Session appelante protégée, ignoré",
                Language::De => "Aufrufende Sitzung geschützt, übersprungen",
                Language::Es => "Sesión invocadora protegida, omitido",
                Language::Pt => "Sessão chamadora protegida, ignorado",
                Language::It => "Sessione chiamante protetta, ignorato",
                Language::Ru => "Сессия вызывающего процесса защищена, пропущено",
                Language::Nl => "Aanroepende sessie beschermd, overgeslagen",
                Language::Pl => "Sesja wywołująca chroniona, pominięto",
                Language::Tr => "Çağıran oturum korunuyor, atlandı",
                Language::Ar => "جلسة المستدعي محمية، تم التخطي",
                Language::Th => "ข้ามเนื่องจากปกป้องเซสชันผู้เรียก",
                Language::Vi => "Đã bỏ qua do bảo vệ phiên gọi",
                Language::Id => "Sesi pemanggil dilindungi, dilewati",
                Language::Sv => "Anropande session skyddad, hoppad över",
                Language::Da => "Kaldende session beskyttet, sprunget over",
                Language::Nb => "Kallende økt beskyttet, hoppet over",
                Language::Fi => "Kutistava istunto suojattu, ohitettu",
                Language::Cs => "Volající relace chráněna, přeskočeno",
                Language::Uk => "Сесію викликача захищено, пропущено",
                Language::En => "Caller session protected, skipped",
            },
            Self::SkippedCriticalDaemon => match lang {
                Language::ZhHans => "系统底层守护进程受常驻保护，已跳过终止",
                Language::ZhHant => "系統底層守護程序受常駐保護，已跳過結束",
                Language::Ja => "システム保護プロセスのためスキップ",
                Language::Ko => "핵심 시스템 데몬 보호로 건너뜀",
                Language::Fr => "Démon système critique protégé, ignoré",
                Language::De => "Kritischer System-Daemon geschützt, übersprungen",
                Language::Es => "Demonio crítico del sistema protegido, omitido",
                Language::Pt => "Daemon crítico do sistema protegido, ignorado",
                Language::It => "Demone di sistema critico protetto, ignorato",
                Language::Ru => "Критический системный демон защищен, пропущено",
                Language::Nl => "Kritieke systeemdaemon beschermd, overgeslagen",
                Language::Pl => "Krytyczny demon systemowy chroniony, pominięto",
                Language::Tr => "Kritik sistem servisi korunuyor, atlandı",
                Language::Ar => "خدمة النظام الحرجة محمية، تم التخطي",
                Language::Th => "ข้ามเนื่องจากเป็นดีมอนหลักของระบบ",
                Language::Vi => "Đã bỏ qua do tiến trình hệ thống cốt lõi được bảo vệ",
                Language::Id => "Daemon sistem kritis dilindungi, dilewati",
                Language::Sv => "Kritisk systemdaemon skyddad, hoppad över",
                Language::Da => "Kritisk systemdaemon beskyttet, sprunget over",
                Language::Nb => "Kritisk systemdaemon beskyttet, hoppet over",
                Language::Fi => "Kriittinen järjestelmädaemoni suojattu, ohitettu",
                Language::Cs => "Kritický systémový démon chráněn, přeskočeno",
                Language::Uk => "Критичний системний демон захищено, пропущено",
                Language::En => "Critical system daemon protected, skipped",
            },
            Self::FailedPermissionDenied => match lang {
                Language::ZhHans => "权限拒绝",
                Language::ZhHant => "權限被拒絕",
                Language::Ja => "アクセス拒否",
                Language::Ko => "권한 거부됨 (EPERM)",
                Language::Fr => "Autorisation refusée (EPERM)",
                Language::De => "Zugriff verweigert (EPERM)",
                Language::Es => "Permiso denegado (EPERM)",
                Language::Pt => "Permissão negada (EPERM)",
                Language::It => "Permesso negato (EPERM)",
                Language::Ru => "Отказано в доступе (EPERM)",
                Language::Nl => "Toegang geweigerd (EPERM)",
                Language::Pl => "Brak uprawnień (EPERM)",
                Language::Tr => "İzin reddedildi (EPERM)",
                Language::Ar => "تم رفض الإذن (EPERM)",
                Language::Th => "สิทธิ์ถูกปฏิเสธ (EPERM)",
                Language::Vi => "Từ chối quyền truy cập (EPERM)",
                Language::Id => "Izin ditolak (EPERM)",
                Language::Sv => "Behörighet nekad (EPERM)",
                Language::Da => "Tilladelse nægtet (EPERM)",
                Language::Nb => "Tilgang nektet (EPERM)",
                Language::Fi => "Käyttö estetty (EPERM)",
                Language::Cs => "Oprávnění odepřeno (EPERM)",
                Language::Uk => "Відмовлено у доступі (EPERM)",
                Language::En => "Permission denied (EPERM)",
            },
            Self::FailedDispatch => match lang {
                Language::ZhHans => "信号派发失败",
                Language::ZhHant => "訊號派發失敗",
                Language::Ja => "シグナル送信失敗",
                Language::Ko => "시그널 전송 실패",
                Language::Fr => "Échec d'envoi du signal",
                Language::De => "Signalversand fehlgeschlagen",
                Language::Es => "Error al enviar señal",
                Language::Pt => "Falha ao enviar sinal",
                Language::It => "Invio segnale non riuscito",
                Language::Ru => "Ошибка отправки сигнала",
                Language::Nl => "Signaal verzenden mislukt",
                Language::Pl => "Nie udało się wysłać sygnału",
                Language::Tr => "Sinyal gönderimi başarısız",
                Language::Ar => "فشل إرسال الإشارة",
                Language::Th => "ส่งสัญญาณไม่สำเร็จ",
                Language::Vi => "Gửi tín hiệu thất bại",
                Language::Id => "Gagal mengirim sinyal",
                Language::Sv => "Kunde inte skicka signal",
                Language::Da => "Kunne ikke sende signal",
                Language::Nb => "Kunne ikke sende signal",
                Language::Fi => "Signaalin lähetys epäonnistui",
                Language::Cs => "Odeslání signálu selhalo",
                Language::Uk => "Помилка надсилання сигналу",
                Language::En => "Signal dispatch failed",
            },
            Self::FailedTimeout => match lang {
                Language::ZhHans => "终止超时 (访达)",
                Language::ZhHant => "結束逾時 (Finder)",
                Language::Ja => "終了タイムアウト (Finder)",
                Language::Ko => "종료 시간 초과 (Finder)",
                Language::Fr => "Délai d'arrêt dépassé (Finder)",
                Language::De => "Zeitüberschreitung beim Beenden (Finder)",
                Language::Es => "Tiempo de espera agotado (Finder)",
                Language::Pt => "Tempo limite excedido (Finder)",
                Language::It => "Timeout di terminazione (Finder)",
                Language::Ru => "Тайм-аут завершения (Finder)",
                Language::Nl => "Time-out bij afsluiten (Finder)",
                Language::Pl => "Przekroczono czas zakończenia (Finder)",
                Language::Tr => "Sonlandırma zaman aşımı (Finder)",
                Language::Ar => "انتهت مهلة الإنهاء (Finder)",
                Language::Th => "หมดเวลาการยุติการทำงาน (Finder)",
                Language::Vi => "Quá thời gian chờ kết thúc (Finder)",
                Language::Id => "Batas waktu penghentian habis (Finder)",
                Language::Sv => "Tidsgräns överskriden vid avslut (Finder)",
                Language::Da => "Timeout ved afslutning (Finder)",
                Language::Nb => "Tidsavbrudd ved avslutning (Finder)",
                Language::Fi => "Lopetuksen aikakatkaisu (Finder)",
                Language::Cs => "Vypršel čas ukončení (Finder)",
                Language::Uk => "Перевищено час завершення (Finder)",
                Language::En => "Termination timed out (Finder)",
            },
            Self::FailedKill => match lang {
                Language::ZhHans => "强制终止失败 (SIGKILL)",
                Language::ZhHant => "強制結束失敗 (SIGKILL)",
                Language::Ja => "強制終了失敗 (SIGKILL)",
                Language::Ko => "강제 종료 실패 (SIGKILL)",
                Language::Fr => "Échec de l'arrêt forcé (SIGKILL)",
                Language::De => "Erzwungenes Beenden fehlgeschlagen (SIGKILL)",
                Language::Es => "Error en finalización forzosa (SIGKILL)",
                Language::Pt => "Falha no encerramento forçado (SIGKILL)",
                Language::It => "Terminazione forzata non riuscita (SIGKILL)",
                Language::Ru => "Ошибка принудительного завершения (SIGKILL)",
                Language::Nl => "Geforceerd afsluiten mislukt (SIGKILL)",
                Language::Pl => "Nie powiodło się wymuszone zakończenie (SIGKILL)",
                Language::Tr => "Zorla sonlandırma başarısız (SIGKILL)",
                Language::Ar => "فشل الإنهاء القسري (SIGKILL)",
                Language::Th => "บังคับยุติการทำงานไม่สำเร็จ (SIGKILL)",
                Language::Vi => "Buộc kết thúc thất bại (SIGKILL)",
                Language::Id => "Gagal menghentikan paksa (SIGKILL)",
                Language::Sv => "Tvingat avslut misslyckades (SIGKILL)",
                Language::Da => "Tvunget afslutning mislykkedes (SIGKILL)",
                Language::Nb => "Tvunget avslutning mislyktes (SIGKILL)",
                Language::Fi => "Pakotettu lopetus epäonnistui (SIGKILL)",
                Language::Cs => "Vynucené ukončení selhalo (SIGKILL)",
                Language::Uk => "Помилка примусового завершення (SIGKILL)",
                Language::En => "Force termination failed (SIGKILL)",
            },
            Self::Unknown => match lang {
                Language::ZhHans => "未知状态",
                Language::ZhHant => "未知狀態",
                Language::Ja => "不明な状態",
                Language::Ko => "알 수 없는 상태",
                Language::Fr => "État inconnu",
                Language::De => "Unbekannter Status",
                Language::Es => "Estado desconocido",
                Language::Pt => "Status desconhecido",
                Language::It => "Stato sconosciuto",
                Language::Ru => "Неизвестный статус",
                Language::Nl => "Onbekende status",
                Language::Pl => "Nieznany status",
                Language::Tr => "Bilinmeyen durum",
                Language::Ar => "حالة غير معروفة",
                Language::Th => "สถานะไม่ทราบแน่ชัด",
                Language::Vi => "Trạng thái không xác định",
                Language::Id => "Status tidak diketahui",
                Language::Sv => "Okänd status",
                Language::Da => "Ukendt status",
                Language::Nb => "Ukjent status",
                Language::Fi => "Tuntematon tila",
                Language::Cs => "Neznámý stav",
                Language::Uk => "Невідомий стан",
                Language::En => "Unknown status",
            },
        }
    }
}

/// Localized diagnostic and whitelist match formatting helpers (24 languages).
pub struct CoreMessages;

impl CoreMessages {
    #[must_use]
    pub fn caller_lineage_error(pid: i32, lang: Language) -> String {
        match lang {
            Language::ZhHans => format!("进程 PID {pid} 属于当前调用者祖先会话链路"),
            Language::ZhHant => format!("處理程序 PID {pid} 屬於目前呼叫者工作階段連結"),
            Language::Ja => {
                format!("プロセス PID {pid} は現在の呼び出し元セッションに属しています")
            }
            Language::Ko => format!("프로세스 PID {pid}은(는) 현재 호출자 세션 계보에 속합니다"),
            Language::Fr => {
                format!("Le processus PID {pid} appartient à la lignée de session appelante")
            }
            Language::De => format!("Prozess PID {pid} gehört zur aufrufenden Sitzungshierarchie"),
            Language::Es => {
                format!("El proceso PID {pid} pertenece a la línea de sesión invocadora")
            }
            Language::Pt => format!("O processo PID {pid} pertence à linhagem da sessão chamadora"),
            Language::It => {
                format!("Il processo PID {pid} appartiene alla catena della sessione chiamante")
            }
            Language::Ru => format!("Процесс PID {pid} принадлежит цепочке вызывающей сессии"),
            Language::Nl => format!("Proces PID {pid} behoort tot de aanroepende sessieketen"),
            Language::Pl => format!("Proces PID {pid} należy do łańcucha sesji wywołującej"),
            Language::Tr => format!("PID {pid} süreci çağıran oturum zincirine ait"),
            Language::Ar => format!("العملية PID {pid} تنتمي إلى سلسلة جلسة المستدعي"),
            Language::Th => format!("โปรเซส PID {pid} อยู่ในสายเซสชันของผู้เรียกปัจจุบัน"),
            Language::Vi => format!("Tiến trình PID {pid} thuộc chuỗi phiên gọi hiện tại"),
            Language::Id => format!("Proses PID {pid} termasuk dalam silsilah sesi pemanggil"),
            Language::Sv => format!("Processen PID {pid} tillhör den anropande sessionskedjan"),
            Language::Da => format!("Processen PID {pid} tilhører den kaldende sessionskæde"),
            Language::Nb => format!("Prosessen PID {pid} tilhører den kallende øktkjeden"),
            Language::Fi => format!("Prosessi PID {pid} kuuluu kutsuvan istunnon ketjuun"),
            Language::Cs => format!("Proces PID {pid} patří do řetězce volající relace"),
            Language::Uk => format!("Процес PID {pid} належить до ланцюжка викликаючої сесії"),
            Language::En => format!("Process PID {pid} belongs to the caller session lineage"),
        }
    }

    #[must_use]
    pub const fn critical_daemon_error(lang: Language) -> &'static str {
        match lang {
            Language::ZhHans => "系统底层关键守护服务禁止强制终止",
            Language::ZhHant => "系統底層關鍵守護服務禁止強制結束",
            Language::Ja => "重要なシステムデーモンは終了できません",
            Language::Ko => "핵심 시스템 데몬은 강제 종료할 수 없습니다",
            Language::Fr => "Les démons système critiques ne peuvent pas être terminés",
            Language::De => "Kritische System-Daemons dürfen nicht beendet werden",
            Language::Es => "Los demonios críticos del sistema no pueden finalizarse",
            Language::Pt => "Daemons críticos do sistema não podem ser encerrados",
            Language::It => "I demoni critici di sistema non possono essere terminati",
            Language::Ru => "Критические системные демоны нельзя принудительно завершать",
            Language::Nl => "Kritieke systeemdaemons mogen niet worden beëindigd",
            Language::Pl => "Krytycznych demonów systemowych nie można wymuszenie zakończyć",
            Language::Tr => "Kritik sistem servisleri zorla sonlandırılamaz",
            Language::Ar => "لا يمكن إنهاء خدمات النظام الحرجة قسريا",
            Language::Th => "ไม่สามารถบังคับยุติดีมอนหลักของระบบได้",
            Language::Vi => "Không thể buộc kết thúc các tiến trình hệ thống cốt lõi",
            Language::Id => "Daemon sistem kritis tidak dapat dihentikan secara paksa",
            Language::Sv => "Kritiska systemdaemoner kan inte tvångsavslutas",
            Language::Da => "Kritiske systemdaemoner kan ikke tvangsafsluttes",
            Language::Nb => "Kritiske systemdaemoner kan ikke tvangsavsluttes",
            Language::Fi => "Kriittisiä järjestelmädaemoneja ei voi lopettaa pakotetusti",
            Language::Cs => "Kritické systémové démony nelze vynuceně ukončit",
            Language::Uk => "Критичні системні демони не можна примусово завершувати",
            Language::En => "Critical system daemons cannot be forcibly terminated",
        }
    }

    #[must_use]
    pub const fn finder_timeout_error(lang: Language) -> &'static str {
        match lang {
            Language::ZhHans => {
                "访达未能按时响应退出请求，避免发送 SIGKILL 导致 launchd 异常闪回重拉"
            }
            Language::ZhHant => {
                "Finder 未能即時回應結束請求，避免傳送 SIGKILL 導致 launchd 異常閃回重新啟動"
            }
            Language::Ja => {
                "Finder が制限時間内に終了しなかったため、launchd による異常再起動を防ぐべく SIGKILL 送信を回避しました"
            }
            Language::Ko => {
                "Finder가 제한 시간 내에 응답하지 않았습니다. launchd 비정상 재시작을 방지하기 위해 SIGKILL을 생략했습니다"
            }
            Language::Fr => {
                "Finder n'a pas répondu à temps ; SIGKILL évité pour empêcher un redémarrage launchd"
            }
            Language::De => {
                "Finder hat nicht rechtzeitig reagiert; SIGKILL vermieden, um launchd-Neustart zu verhindern"
            }
            Language::Es => {
                "Finder no respondió a tiempo; se omitió SIGKILL para evitar el reinicio automático de launchd"
            }
            Language::Pt => {
                "Finder não respondeu a tempo; SIGKILL evitado para impedir reinicialização pelo launchd"
            }
            Language::It => {
                "Finder non ha risposto in tempo; SIGKILL evitato per impedire il riavvio automatico di launchd"
            }
            Language::Ru => {
                "Finder не ответил вовремя; SIGKILL пропущен для предотвращения перезапуска launchd"
            }
            Language::Nl => {
                "Finder reageerde niet op tijd; SIGKILL vermeden om herstart door launchd te voorkomen"
            }
            Language::Pl => {
                "Finder nie odpowiedział na czas; pominięto SIGKILL, aby uniknąć ponownego uruchomienia przez launchd"
            }
            Language::Tr => {
                "Finder zamanında yanıt vermedi; launchd yeniden başlatmasını önlemek için SIGKILL gönderilmedi"
            }
            Language::Ar => {
                "لم يستجب Finder في الوقت المحدد؛ تم تجنب SIGKILL لمنع إعادة التشغيل بواسطة launchd"
            }
            Language::Th => "Finder ไม่ตอบสนองตามเวลา หลีกเลี่ยง SIGKILL เพื่อป้องกัน launchd เปิดใหม่",
            Language::Vi => {
                "Finder không phản hồi kịp thời; đã tránh gửi SIGKILL để ngăn launchd tự khởi động lại"
            }
            Language::Id => {
                "Finder tidak merespons tepat waktu; SIGKILL dihindari agar launchd tidak memulai ulang"
            }
            Language::Sv => {
                "Finder svarade inte i tid; SIGKILL undveks för att förhindra omstart av launchd"
            }
            Language::Da => {
                "Finder svarede ikke i tide; SIGKILL undgået for at forhindre genstart fra launchd"
            }
            Language::Nb => {
                "Finder svarte ikke i tide; SIGKILL unngått for å hindre omstart fra launchd"
            }
            Language::Fi => {
                "Finder ei vastannut ajoissa; SIGKILL vältettiin launchd-uudelleenkäynnistyksen estämiseksi"
            }
            Language::Cs => {
                "Finder neodpověděl včas; SIGKILL nebyl odeslán, aby nedošlo k restartu přes launchd"
            }
            Language::Uk => {
                "Finder не відповів вчасно; SIGKILL пропущено для запобігання перезапуску launchd"
            }
            Language::En => {
                "Finder did not respond in time; avoiding SIGKILL to prevent launchd abnormal respawn"
            }
        }
    }

    #[must_use]
    pub const fn finder_dispatch_error(lang: Language) -> &'static str {
        match lang {
            Language::ZhHans => "无法通过 AppKit 向访达派发有序退出请求",
            Language::ZhHant => "無法透過 AppKit 向 Finder 派發有序結束請求",
            Language::Ja => "AppKit 経由で Finder に終了リクエストを送信できませんでした",
            Language::Ko => "AppKit을 통해 Finder에 정상 종료 요청을 보낼 수 없습니다",
            Language::Fr => "Impossible d'envoyer la demande de fermeture AppKit à Finder",
            Language::De => "AppKit-Beendigungsanforderung konnte nicht an Finder gesendet werden",
            Language::Es => "No se pudo enviar la solicitud de cierre de AppKit a Finder",
            Language::Pt => {
                "Não foi possível enviar a solicitação de encerramento AppKit ao Finder"
            }
            Language::It => "Impossibile inviare la richiesta di chiusura AppKit a Finder",
            Language::Ru => "Не удалось отправить запрос завершения AppKit для Finder",
            Language::Nl => "Kan AppKit-afsluitverzoek niet naar Finder sturen",
            Language::Pl => "Nie udało się wysłać żądania zamknięcia AppKit do Finder",
            Language::Tr => "Finder için AppKit kapatma isteği gönderilemedi",
            Language::Ar => "تعذر إرسال طلب إنهاء AppKit إلى Finder",
            Language::Th => "ไม่สามารถส่งคำขอยุติการทำงานผ่าน AppKit ไปยัง Finder ได้",
            Language::Vi => "Không thể gửi yêu cầu thoát qua AppKit tới Finder",
            Language::Id => "Gagal mengirim permintaan keluar AppKit ke Finder",
            Language::Sv => "Kunde inte skicka AppKit-avslutningsbegäran till Finder",
            Language::Da => "Kunne ikke sende AppKit-afslutningsanmodning til Finder",
            Language::Nb => "Kunne ikke sende AppKit-avslutningsforespørsel til Finder",
            Language::Fi => "AppKit-lopetuspyynnön lähetys Finderille epäonnistui",
            Language::Cs => "Nepodařilo se odeslat požadavek na ukončení AppKit pro Finder",
            Language::Uk => "Не вдалося надіслати запит завершення AppKit для Finder",
            Language::En => "Failed to dispatch AppKit voluntary termination request to Finder",
        }
    }

    #[must_use]
    pub fn purge_failed_error(code: Option<i32>, detail: &str, lang: Language) -> String {
        match lang {
            Language::ZhHans => format!("purge 执行失败 (退出码 {code:?}): {detail}"),
            Language::ZhHant => format!("purge 執行失敗 (結束代碼 {code:?}): {detail}"),
            Language::Ja => format!("purge の実行に失敗しました (終了コード {code:?}): {detail}"),
            Language::Ko => format!("purge 실행 실패 (종료 코드 {code:?}): {detail}"),
            Language::Fr => format!("Échec de purge (code {code:?}): {detail}"),
            Language::De => format!("purge fehlgeschlagen (Exit-Code {code:?}): {detail}"),
            Language::Es => format!("Error al ejecutar purge (código {code:?}): {detail}"),
            Language::Pt => format!("Falha ao executar purge (código {code:?}): {detail}"),
            Language::It => format!("Esecuzione di purge non riuscita (codice {code:?}): {detail}"),
            Language::Ru => format!("Ошибка выполнения purge (код {code:?}): {detail}"),
            Language::Nl => format!("purge mislukt (exitcode {code:?}): {detail}"),
            Language::Pl => format!("Błąd wykonania purge (kod {code:?}): {detail}"),
            Language::Tr => format!("purge başarısız oldu (çıkış kodu {code:?}): {detail}"),
            Language::Ar => format!("فشل تنفيذ purge (رمز الخروج {code:?}): {detail}"),
            Language::Th => format!("เรียกใช้ purge ไม่สำเร็จ (รหัสออก {code:?}): {detail}"),
            Language::Vi => format!("Thực thi purge thất bại (mã thoát {code:?}): {detail}"),
            Language::Id => format!("purge gagal dijalankan (kode keluar {code:?}): {detail}"),
            Language::Sv => format!("purge misslyckades (slutkod {code:?}): {detail}"),
            Language::Da => format!("purge mislykkedes (afslutningskode {code:?}): {detail}"),
            Language::Nb => format!("purge mislyktes (avslutningskode {code:?}): {detail}"),
            Language::Fi => format!("purge epäonnistui (paluukoodi {code:?}): {detail}"),
            Language::Cs => format!("Spuštění purge selhalo (kód {code:?}): {detail}"),
            Language::Uk => format!("Помилка виконання purge (код {code:?}): {detail}"),
            Language::En => format!("purge failed (exit code {code:?}): {detail}"),
        }
    }

    #[must_use]
    pub fn match_caller_lineage(pid: i32, lang: Language) -> String {
        match lang {
            Language::ZhHans => format!("进程 PID 处于当前调用者会话链路 ({pid})"),
            Language::ZhHant => format!("處理程序 PID 位於目前呼叫者工作階段連結 ({pid})"),
            Language::Ja => format!("PID {pid} は呼び出し元セッション系統に属しています"),
            Language::Ko => format!("PID {pid}이(가) 호출자 세션 계보에 포함됨"),
            Language::Fr => format!("PID {pid} dans la lignée de session appelante"),
            Language::De => format!("PID {pid} in der aufrufenden Sitzungshierarchie"),
            Language::Es => format!("PID {pid} en la línea de sesión invocadora"),
            Language::Pt => format!("PID {pid} na linhagem da sessão chamadora"),
            Language::It => format!("PID {pid} nella catena della sessione chiamante"),
            Language::Ru => format!("PID {pid} в цепочке вызывающей сессии"),
            Language::Nl => format!("PID {pid} in de aanroepende sessieketen"),
            Language::Pl => format!("PID {pid} w łańcuchu sesji wywołującej"),
            Language::Tr => format!("PID {pid} çağıran oturum zincirinde"),
            Language::Ar => format!("PID {pid} ضمن سلسلة جلسة المستدعي"),
            Language::Th => format!("PID {pid} อยู่ในสายเซสชันผู้เรียก"),
            Language::Vi => format!("PID {pid} nằm trong chuỗi phiên gọi"),
            Language::Id => format!("PID {pid} dalam silsilah sesi pemanggil"),
            Language::Sv => format!("PID {pid} i anropande sessionskedja"),
            Language::Da => format!("PID {pid} i kaldende sessionskæde"),
            Language::Nb => format!("PID {pid} i kallende øktkjede"),
            Language::Fi => format!("PID {pid} kutsuvan istunnon ketjussa"),
            Language::Cs => format!("PID {pid} v řetězci volající relace"),
            Language::Uk => format!("PID {pid} у ланцюжку викликаючої сесії"),
            Language::En => format!("PID {pid} in caller session lineage"),
        }
    }

    #[must_use]
    pub fn match_rule(
        tier: WhitelistTier,
        is_bundle_id: bool,
        value: &str,
        lang: Language,
    ) -> String {
        let prefix = match (tier, is_bundle_id) {
            (WhitelistTier::L1CoreOs, true) => match lang {
                Language::ZhHans => "系统核心包名",
                Language::ZhHant => "系統核心套件識別碼",
                Language::Ja => "システムコア Bundle ID",
                Language::Ko => "시스템 코어 번들 ID",
                Language::Fr => "ID de paquet système",
                Language::De => "Systemkern-Bundle-ID",
                Language::Es => "ID de paquete del núcleo",
                Language::Pt => "Bundle ID do núcleo",
                Language::It => "Bundle ID core di sistema",
                Language::Ru => "Bundle ID ядра системы",
                Language::Nl => "Systeemkern Bundle ID",
                Language::Pl => "Bundle ID rdzenia systemu",
                Language::Tr => "Sistem çekirdeği paket kimliği",
                Language::Ar => "معرف حزمة نواة النظام",
                Language::Th => "Bundle ID แกนระบบ",
                Language::Vi => "Bundle ID cốt lõi hệ thống",
                Language::Id => "Bundle ID inti sistem",
                Language::Sv => "Systemkärna Bundle ID",
                Language::Da => "Systemkerne Bundle ID",
                Language::Nb => "Systemkjerne Bundle ID",
                Language::Fi => "Järjestelmäytimen Bundle ID",
                Language::Cs => "Bundle ID jádra systému",
                Language::Uk => "Bundle ID ядра системи",
                Language::En => "Core OS bundle ID",
            },
            (WhitelistTier::L1CoreOs, false) => match lang {
                Language::ZhHans => "系统核心应用名",
                Language::ZhHant => "系統核心應用程式名稱",
                Language::Ja => "システムコアアプリ名",
                Language::Ko => "시스템 코어 앱 이름",
                Language::Fr => "Nom d'application système",
                Language::De => "Systemkern-App-Name",
                Language::Es => "Nombre de app del núcleo",
                Language::Pt => "Nome de app do núcleo",
                Language::It => "Nome app core di sistema",
                Language::Ru => "Имя системного приложения",
                Language::Nl => "Systeemkern-appnaam",
                Language::Pl => "Nazwa aplikacji rdzenia",
                Language::Tr => "Sistem çekirdeği uygulama adı",
                Language::Ar => "اسم تطبيق نواة النظام",
                Language::Th => "ชื่อแอปแกนระบบ",
                Language::Vi => "Tên ứng dụng cốt lõi",
                Language::Id => "Nama aplikasi inti sistem",
                Language::Sv => "Systemkärna-appnamn",
                Language::Da => "Systemkerne-appnavn",
                Language::Nb => "Systemkjerne-appnavn",
                Language::Fi => "Järjestelmäytimen sovellusnimi",
                Language::Cs => "Název aplikace jádra",
                Language::Uk => "Назва системного додатку",
                Language::En => "Core OS app name",
            },
            (WhitelistTier::L2ContextShell, true) => match lang {
                Language::ZhHans => "终端/IDE 包名",
                Language::ZhHant => "終端/IDE 套件識別碼",
                Language::Ja => "端末/IDE Bundle ID",
                Language::Ko => "터미널/IDE 번들 ID",
                Language::Fr => "ID de paquet terminal/IDE",
                Language::De => "Terminal/IDE-Bundle-ID",
                Language::Es => "ID de paquete terminal/IDE",
                Language::Pt => "Bundle ID de terminal/IDE",
                Language::It => "Bundle ID terminale/IDE",
                Language::Ru => "Bundle ID терминала/IDE",
                Language::Nl => "Terminal/IDE Bundle ID",
                Language::Pl => "Bundle ID terminala/IDE",
                Language::Tr => "Terminal/IDE paket kimliği",
                Language::Ar => "معرف حزمة الطرفية/IDE",
                Language::Th => "Bundle ID เทอร์มินัล/IDE",
                Language::Vi => "Bundle ID terminal/IDE",
                Language::Id => "Bundle ID terminal/IDE",
                Language::Sv => "Terminal/IDE Bundle ID",
                Language::Da => "Terminal/IDE Bundle ID",
                Language::Nb => "Terminal/IDE Bundle ID",
                Language::Fi => "Päätteen/IDE:n Bundle ID",
                Language::Cs => "Bundle ID terminálu/IDE",
                Language::Uk => "Bundle ID термінала/IDE",
                Language::En => "Terminal/IDE bundle ID",
            },
            (WhitelistTier::L2ContextShell, false) => match lang {
                Language::ZhHans => "终端/IDE 应用名",
                Language::ZhHant => "終端/IDE 應用程式名稱",
                Language::Ja => "端末/IDE アプリ名",
                Language::Ko => "터미널/IDE 앱 이름",
                Language::Fr => "Nom d'application terminal/IDE",
                Language::De => "Terminal/IDE-App-Name",
                Language::Es => "Nombre de app terminal/IDE",
                Language::Pt => "Nome de app terminal/IDE",
                Language::It => "Nome app terminale/IDE",
                Language::Ru => "Имя терминала/IDE",
                Language::Nl => "Terminal/IDE-appnaam",
                Language::Pl => "Nazwa terminala/IDE",
                Language::Tr => "Terminal/IDE uygulama adı",
                Language::Ar => "اسم تطبيق الطرفية/IDE",
                Language::Th => "ชื่อแอปเทอร์มินัล/IDE",
                Language::Vi => "Tên ứng dụng terminal/IDE",
                Language::Id => "Nama aplikasi terminal/IDE",
                Language::Sv => "Terminal/IDE-appnamn",
                Language::Da => "Terminal/IDE-appnavn",
                Language::Nb => "Terminal/IDE-appnavn",
                Language::Fi => "Päätteen/IDE:n sovellusnimi",
                Language::Cs => "Název terminálu/IDE",
                Language::Uk => "Назва термінала/IDE",
                Language::En => "Terminal/IDE app name",
            },
            (WhitelistTier::L3PersistentUtilities, true) => match lang {
                Language::ZhHans => "常驻基础设施包名",
                Language::ZhHant => "常駐基礎設施套件識別碼",
                Language::Ja => "常駐ユーティリティ Bundle ID",
                Language::Ko => "상주 유틸리티 번들 ID",
                Language::Fr => "ID de paquet utilitaire résident",
                Language::De => "Dienstprogramm-Bundle-ID",
                Language::Es => "ID de paquete utilidad residente",
                Language::Pt => "Bundle ID utilitário residente",
                Language::It => "Bundle ID utilità residente",
                Language::Ru => "Bundle ID системной утилиты",
                Language::Nl => "Permanente tool Bundle ID",
                Language::Pl => "Bundle ID narzędzia rezydentnego",
                Language::Tr => "Yerleşik araç paket kimliği",
                Language::Ar => "معرف حزمة الأداة الدائمة",
                Language::Th => "Bundle ID ยูทิลิตี้ประจำ",
                Language::Vi => "Bundle ID tiện ích thường trú",
                Language::Id => "Bundle ID utilitas residen",
                Language::Sv => "Resident verktyg Bundle ID",
                Language::Da => "Permanent værktøj Bundle ID",
                Language::Nb => "Fast verktøy Bundle ID",
                Language::Fi => "Pysyvän apuohjelman Bundle ID",
                Language::Cs => "Bundle ID rezidentního nástroje",
                Language::Uk => "Bundle ID системної утиліти",
                Language::En => "Persistent utility bundle ID",
            },
            (WhitelistTier::L3PersistentUtilities, false) => match lang {
                Language::ZhHans => "常驻基础设施应用名",
                Language::ZhHant => "常駐基礎設施應用程式名稱",
                Language::Ja => "常駐ユーティリティアプリ名",
                Language::Ko => "상주 유틸리티 앱 이름",
                Language::Fr => "Nom d'utilitaire résident",
                Language::De => "Dienstprogramm-App-Name",
                Language::Es => "Nombre de utilidad residente",
                Language::Pt => "Nome de utilitário residente",
                Language::It => "Nome utilità residente",
                Language::Ru => "Имя системной утилиты",
                Language::Nl => "Permanente tool-appnaam",
                Language::Pl => "Nazwa narzędzia rezydentnego",
                Language::Tr => "Yerleşik araç uygulama adı",
                Language::Ar => "اسم الأداة الدائمة",
                Language::Th => "ชื่อแอปยูทิลิตี้ประจำ",
                Language::Vi => "Tên tiện ích thường trú",
                Language::Id => "Nama utilitas residen",
                Language::Sv => "Resident verktyg-appnamn",
                Language::Da => "Permanent værktøj-appnavn",
                Language::Nb => "Fast verktøy-appnavn",
                Language::Fi => "Pysyvän apuohjelman nimi",
                Language::Cs => "Název rezidentního nástroje",
                Language::Uk => "Назва системної утиліти",
                Language::En => "Persistent utility app name",
            },
            (WhitelistTier::L4UserConfig, true) => match lang {
                Language::ZhHans => "用户配置包名",
                Language::ZhHant => "使用者設定套件識別碼",
                Language::Ja => "ユーザー設定 Bundle ID",
                Language::Ko => "사용자 설정 번들 ID",
                Language::Fr => "ID de paquet config utilisateur",
                Language::De => "Benutzerkonfig-Bundle-ID",
                Language::Es => "ID de paquete de usuario",
                Language::Pt => "Bundle ID de config do usuário",
                Language::It => "Bundle ID config utente",
                Language::Ru => "Пользовательский Bundle ID",
                Language::Nl => "Gebruikersconfig Bundle ID",
                Language::Pl => "Bundle ID konfiguracji użytkownika",
                Language::Tr => "Kullanıcı yapılandırması paket kimliği",
                Language::Ar => "معرف حزمة تكوين المستخدم",
                Language::Th => "Bundle ID การตั้งค่าผู้ใช้",
                Language::Vi => "Bundle ID cấu hình người dùng",
                Language::Id => "Bundle ID konfigurasi pengguna",
                Language::Sv => "Användarkonfig Bundle ID",
                Language::Da => "Brugerkonfiguration Bundle ID",
                Language::Nb => "Brukerkonfig Bundle ID",
                Language::Fi => "Käyttäjäasetuksen Bundle ID",
                Language::Cs => "Bundle ID uživatelské konfigurace",
                Language::Uk => "Користувацький Bundle ID",
                Language::En => "User config bundle ID",
            },
            (WhitelistTier::L4UserConfig, false) => match lang {
                Language::ZhHans => "用户配置应用名",
                Language::ZhHant => "使用者設定應用程式名稱",
                Language::Ja => "ユーザー設定アプリ名",
                Language::Ko => "사용자 설정 앱 이름",
                Language::Fr => "Nom d'app config utilisateur",
                Language::De => "Benutzerkonfig-App-Name",
                Language::Es => "Nombre de app de usuario",
                Language::Pt => "Nome de app de config do usuário",
                Language::It => "Nome app config utente",
                Language::Ru => "Пользовательское имя приложения",
                Language::Nl => "Gebruikersconfig-appnaam",
                Language::Pl => "Nazwa aplikacji użytkownika",
                Language::Tr => "Kullanıcı yapılandırması uygulama adı",
                Language::Ar => "اسم تطبيق تكوين المستخدم",
                Language::Th => "ชื่อแอปการตั้งค่าผู้ใช้",
                Language::Vi => "Tên ứng dụng cấu hình người dùng",
                Language::Id => "Nama aplikasi konfigurasi pengguna",
                Language::Sv => "Användarkonfig-appnamn",
                Language::Da => "Brugerkonfiguration-appnavn",
                Language::Nb => "Brukerkonfig-appnavn",
                Language::Fi => "Käyttäjäasetuksen sovellusnimi",
                Language::Cs => "Název aplikace uživatele",
                Language::Uk => "Користувацька назва додатку",
                Language::En => "User config app name",
            },
            (WhitelistTier::L4CliOverride, _) => match lang {
                Language::ZhHans => "命令行 -k 参数命中",
                Language::ZhHant => "命令列 -k 參數命中",
                Language::Ja => "CLI -k 保護ルール一致",
                Language::Ko => "CLI -k 유지 규칙 일치",
                Language::Fr => "Règle CLI -k correspondante",
                Language::De => "CLI -k Schutzregel aktiv",
                Language::Es => "Regla CLI -k coincidente",
                Language::Pt => "Regra CLI -k correspondente",
                Language::It => "Regola CLI -k corrispondente",
                Language::Ru => "Совпадение правила CLI -k",
                Language::Nl => "CLI -k regel gevonden",
                Language::Pl => "Dopasowano regułę CLI -k",
                Language::Tr => "CLI -k koruma kuralı eşleşti",
                Language::Ar => "تطابق قاعدة CLI -k",
                Language::Th => "ตรงกับกฎ CLI -k",
                Language::Vi => "Khớp quy tắc giữ lại CLI -k",
                Language::Id => "Aturan CLI -k cocok",
                Language::Sv => "CLI -k regel matchade",
                Language::Da => "CLI -k regel matchede",
                Language::Nb => "CLI -k regel matchet",
                Language::Fi => "CLI -k sääntö täsmäsi",
                Language::Cs => "Shoda s pravidlem CLI -k",
                Language::Uk => "Збіг правила CLI -k",
                Language::En => "CLI -k keep rule matched",
            },
        };
        format!("{prefix}: {value}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_language_from_locale_str() {
        assert_eq!(Language::from_locale_str("en-US"), Language::En);
        assert_eq!(Language::from_locale_str("zh-Hans-CN"), Language::ZhHans);
        assert_eq!(Language::from_locale_str("zh_CN.UTF-8"), Language::ZhHans);
        assert_eq!(Language::from_locale_str("zh-TW"), Language::ZhHant);
        assert_eq!(Language::from_locale_str("zh_HK.UTF-8"), Language::ZhHant);
        assert_eq!(Language::from_locale_str("ja_JP"), Language::Ja);
        assert_eq!(Language::from_locale_str("fr-FR"), Language::Fr);
        assert_eq!(Language::from_locale_str("de-DE"), Language::De);
        assert_eq!(Language::from_locale_str("uk_UA"), Language::Uk);
        assert_eq!(Language::from_locale_str("nb_NO"), Language::Nb);
        assert_eq!(Language::from_locale_str("nn_NO"), Language::Nb);
        assert_eq!(Language::from_locale_str("in_ID"), Language::Id);
    }

    #[test]
    fn test_bcp47_subtag_boundary_prevents_false_prefix_matches() {
        for invalid in [
            "default", "none", "true", "firefox", "auto", "system", "data", "item",
        ] {
            assert_eq!(
                Language::parse_locale(invalid),
                None,
                "'{invalid}' must not falsely match a 2-letter language prefix"
            );
            assert_eq!(Language::from_locale_str(invalid), Language::En);
        }
    }

    #[test]
    fn test_detect_from_env_values_skips_posix_c_and_supports_gnu_language_list() {
        assert_eq!(
            Language::detect_from_env_values(["C.UTF-8", "POSIX", "ja_JP.UTF-8"]),
            Some(Language::Ja)
        );
        assert_eq!(
            Language::detect_from_env_values(["C.utf8", "unknown:ko_KR:en_US"]),
            Some(Language::Ko)
        );
        assert_eq!(Language::detect_from_env_values(["C", "POSIX"]), None);
    }

    #[test]
    fn test_whitelist_tier_localization() {
        let t1 = WhitelistTier::L1CoreOs;
        assert_eq!(t1.code(), "L1");
        assert_eq!(t1.identifier(), "l1_core_os");
        assert_eq!(t1.localized_label(Language::En), "L1: Core OS");
        assert_eq!(t1.localized_label(Language::ZhHans), "L1:系统核心");
        assert_eq!(t1.localized_label(Language::ZhHant), "L1:系統核心");
        assert_eq!(t1.localized_label(Language::Ja), "L1:システムコア");

        let t2 = WhitelistTier::L2ContextShell;
        assert_eq!(t2.localized_label(Language::En), "L2: Context Shell");
        assert_eq!(t2.localized_label(Language::ZhHans), "L2:会话终端");

        let t4 = WhitelistTier::L4CliOverride;
        assert_eq!(t4.code(), "CLI");
        assert_eq!(t4.identifier(), "l4_cli_override");
        assert_eq!(t4.localized_label(Language::En), "L4: CLI Override");
    }

    #[test]
    fn test_status_code_localization() {
        let sc = TerminationStatusCode::SuccessSigterm;
        assert_eq!(
            sc.localized_description(Language::En),
            "Terminated gracefully (SIGTERM)"
        );
        assert_eq!(
            sc.localized_description(Language::ZhHans),
            "标准终止成功 (SIGTERM)"
        );

        let sc_daemon = TerminationStatusCode::SkippedCriticalDaemon;
        assert_eq!(
            sc_daemon.localized_description(Language::En),
            "Critical system daemon protected, skipped"
        );
    }

    #[test]
    fn test_all_24_languages_have_non_empty_complete_translations() {
        assert_eq!(Language::all().len(), 24);
        for &lang in Language::all() {
            assert_eq!(Language::from_locale_str(lang.code()), lang);
            for tier in [
                WhitelistTier::L1CoreOs,
                WhitelistTier::L2ContextShell,
                WhitelistTier::L3PersistentUtilities,
                WhitelistTier::L4UserConfig,
                WhitelistTier::L4CliOverride,
            ] {
                assert!(!tier.localized_label(lang).is_empty());
                assert!(!CoreMessages::match_rule(tier, true, "com.example", lang).is_empty());
                assert!(!CoreMessages::match_rule(tier, false, "Example", lang).is_empty());
            }
            for code in [
                TerminationStatusCode::SuccessSigterm,
                TerminationStatusCode::SuccessSigkill,
                TerminationStatusCode::SuccessAppKit,
                TerminationStatusCode::SkippedCallerLineage,
                TerminationStatusCode::SkippedCriticalDaemon,
                TerminationStatusCode::FailedPermissionDenied,
                TerminationStatusCode::FailedDispatch,
                TerminationStatusCode::FailedTimeout,
                TerminationStatusCode::FailedKill,
                TerminationStatusCode::Unknown,
            ] {
                let text = code.localized_description(lang);
                assert!(!text.is_empty());
                if lang != Language::En {
                    assert_ne!(
                        text,
                        code.localized_description(Language::En),
                        "Language {lang:?} must provide native translation for {code:?}"
                    );
                }
            }
            assert!(!CoreMessages::caller_lineage_error(1234, lang).is_empty());
            assert!(!CoreMessages::critical_daemon_error(lang).is_empty());
            assert!(!CoreMessages::finder_timeout_error(lang).is_empty());
            assert!(!CoreMessages::finder_dispatch_error(lang).is_empty());
            assert!(!CoreMessages::purge_failed_error(Some(1), "denied", lang).is_empty());
            assert!(!CoreMessages::match_caller_lineage(1234, lang).is_empty());
        }
    }

    #[test]
    fn test_detect_system_language() {
        let lang = Language::detect_system();
        assert!(!lang.code().is_empty());
    }
}
