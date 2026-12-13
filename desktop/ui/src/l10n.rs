//! Typed localization catalogs, CLDR plural rules, argument formatting, and RTL layout mirroring.
//!
//! All user-visible UI strings resolve through [`Catalog`] and typed [`TextKey`] variants
//! (no ad-hoc string concatenation or runtime format-string panics).

use alloc::format;
use alloc::string::{String, ToString};

use crate::gamma::Rect;

/// Supported UI locales (English source catalog + Arabic RTL + Spanish).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum Locale {
    #[default]
    En,
    Ar,
    Es,
}

/// Horizontal UI layout direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LayoutDir {
    Ltr,
    Rtl,
}

impl Locale {
    /// Parse a BCP-47 language tag (e.g. `"en"`, `"en-US"`, `"ar"`, `"ar-EG"`, `"es-419"`).
    pub fn from_tag(tag: &str) -> Self {
        let primary = tag.split(['-', '_']).next().unwrap_or("");
        if primary.eq_ignore_ascii_case("ar") {
            Self::Ar
        } else if primary.eq_ignore_ascii_case("es") {
            Self::Es
        } else {
            Self::En
        }
    }

    /// Canonical BCP-47 language tag.
    #[inline]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Ar => "ar",
            Self::Es => "es",
        }
    }

    /// Native display name of the locale.
    #[inline]
    pub const fn native_name(self) -> &'static str {
        match self {
            Self::En => "English",
            Self::Ar => "العربية",
            Self::Es => "Español",
        }
    }

    /// Whether this locale uses right-to-left layout mirroring.
    #[inline]
    pub const fn is_rtl(self) -> bool {
        matches!(self, Self::Ar)
    }

    /// Primary horizontal layout direction for this locale.
    #[inline]
    pub const fn layout_dir(self) -> LayoutDir {
        if self.is_rtl() { LayoutDir::Rtl } else { LayoutDir::Ltr }
    }
}

/// Mirror `child` horizontally inside `container` for RTL layout.
#[inline]
pub const fn mirror_rect(container: Rect, child: Rect) -> Rect {
    let offset_from_left = child.x.saturating_sub(container.x);
    let new_x = container.right().saturating_sub(offset_from_left).saturating_sub(child.w as i32);
    Rect::new(new_x, child.y, child.w, child.h)
}

/// Position `child` inside `container`, mirroring horizontally when `dir == LayoutDir::Rtl`.
#[inline]
pub const fn place_rect(container: Rect, child: Rect, dir: LayoutDir) -> Rect {
    match dir {
        LayoutDir::Ltr => child,
        LayoutDir::Rtl => mirror_rect(container, child),
    }
}

/// CLDR cardinal plural categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PluralCategory {
    Zero,
    One,
    Two,
    Few,
    Many,
    Other,
}

/// Evaluate CLDR cardinal plural category for `count` in `locale`.
pub const fn plural_category(locale: Locale, count: u64) -> PluralCategory {
    match locale {
        Locale::En | Locale::Es => {
            if count == 1 {
                PluralCategory::One
            } else {
                PluralCategory::Other
            }
        }
        Locale::Ar => {
            if count == 0 {
                PluralCategory::Zero
            } else if count == 1 {
                PluralCategory::One
            } else if count == 2 {
                PluralCategory::Two
            } else {
                let mod100 = count % 100;
                if mod100 >= 3 && mod100 <= 10 {
                    PluralCategory::Few
                } else if mod100 >= 11 {
                    PluralCategory::Many
                } else {
                    PluralCategory::Other
                }
            }
        }
    }
}

/// Typed desktop message keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TextKey {
    ThemeLight,
    ThemeDark,
    Appearance,
    Ok,
    Cancel,
    Save,
    Delete,
    Open,
    Close,
    Search,
    Settings,
    Files,
    Terminal,
    TextEditor,
    Browser,
    SignIn,
    Lock,
    LogOut,
    Restart,
    ShutDown,
    Privacy,
    Revoke,
    NoResults,
    /// Pluralized: `{n} item(s)`
    ItemCount,
    /// Pluralized: `{n} window(s)`
    WindowCount,
    /// Pluralized: `{n} active permission(s)`
    PermissionCount,
    /// Parameterized: `Welcome, {arg}`
    WelcomeUser,
}

/// Read-only typed string catalog bound to a [`Locale`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Catalog {
    locale: Locale,
}

impl Catalog {
    /// Create a catalog for `locale`.
    #[inline]
    pub const fn new(locale: Locale) -> Self {
        Self { locale }
    }

    /// Active locale of this catalog.
    #[inline]
    pub const fn locale(&self) -> Locale {
        self.locale
    }

    /// Active layout direction of this catalog.
    #[inline]
    pub const fn layout_dir(&self) -> LayoutDir {
        self.locale.layout_dir()
    }

    /// Look up a static localized string for `key`.
    pub const fn get(&self, key: TextKey) -> &'static str {
        match (self.locale, key) {
            (Locale::En, TextKey::ThemeLight) => "Light",
            (Locale::En, TextKey::ThemeDark) => "Dark",
            (Locale::En, TextKey::Appearance) => "Appearance",
            (Locale::En, TextKey::Ok) => "OK",
            (Locale::En, TextKey::Cancel) => "Cancel",
            (Locale::En, TextKey::Save) => "Save",
            (Locale::En, TextKey::Delete) => "Delete",
            (Locale::En, TextKey::Open) => "Open",
            (Locale::En, TextKey::Close) => "Close",
            (Locale::En, TextKey::Search) => "Search",
            (Locale::En, TextKey::Settings) => "Settings",
            (Locale::En, TextKey::Files) => "Files",
            (Locale::En, TextKey::Terminal) => "Terminal",
            (Locale::En, TextKey::TextEditor) => "Text",
            (Locale::En, TextKey::Browser) => "Browser",
            (Locale::En, TextKey::SignIn) => "Sign in",
            (Locale::En, TextKey::Lock) => "Lock",
            (Locale::En, TextKey::LogOut) => "Log out",
            (Locale::En, TextKey::Restart) => "Restart",
            (Locale::En, TextKey::ShutDown) => "Shut down",
            (Locale::En, TextKey::Privacy) => "Privacy",
            (Locale::En, TextKey::Revoke) => "Revoke",
            (Locale::En, TextKey::NoResults) => "No results",
            (Locale::En, TextKey::ItemCount) => "Items",
            (Locale::En, TextKey::WindowCount) => "Windows",
            (Locale::En, TextKey::PermissionCount) => "Active permissions",
            (Locale::En, TextKey::WelcomeUser) => "Welcome",

            (Locale::Ar, TextKey::ThemeLight) => "فاتح",
            (Locale::Ar, TextKey::ThemeDark) => "داكن",
            (Locale::Ar, TextKey::Appearance) => "المظهر",
            (Locale::Ar, TextKey::Ok) => "موافق",
            (Locale::Ar, TextKey::Cancel) => "إلغاء",
            (Locale::Ar, TextKey::Save) => "حفظ",
            (Locale::Ar, TextKey::Delete) => "حذف",
            (Locale::Ar, TextKey::Open) => "فتح",
            (Locale::Ar, TextKey::Close) => "إغلاق",
            (Locale::Ar, TextKey::Search) => "بحث",
            (Locale::Ar, TextKey::Settings) => "الإعدادات",
            (Locale::Ar, TextKey::Files) => "الملفات",
            (Locale::Ar, TextKey::Terminal) => "الطرفية",
            (Locale::Ar, TextKey::TextEditor) => "النص",
            (Locale::Ar, TextKey::Browser) => "المتصفح",
            (Locale::Ar, TextKey::SignIn) => "تسجيل الدخول",
            (Locale::Ar, TextKey::Lock) => "قفل",
            (Locale::Ar, TextKey::LogOut) => "تسجيل الخروج",
            (Locale::Ar, TextKey::Restart) => "إعادة التشغيل",
            (Locale::Ar, TextKey::ShutDown) => "إيقاف التشغيل",
            (Locale::Ar, TextKey::Privacy) => "الخصوصية",
            (Locale::Ar, TextKey::Revoke) => "إلغاء الإذن",
            (Locale::Ar, TextKey::NoResults) => "لا توجد نتائج",
            (Locale::Ar, TextKey::ItemCount) => "عناصر",
            (Locale::Ar, TextKey::WindowCount) => "نوافذ",
            (Locale::Ar, TextKey::PermissionCount) => "الأذونات النشطة",
            (Locale::Ar, TextKey::WelcomeUser) => "مرحباً",

            (Locale::Es, TextKey::ThemeLight) => "Claro",
            (Locale::Es, TextKey::ThemeDark) => "Oscuro",
            (Locale::Es, TextKey::Appearance) => "Apariencia",
            (Locale::Es, TextKey::Ok) => "Aceptar",
            (Locale::Es, TextKey::Cancel) => "Cancelar",
            (Locale::Es, TextKey::Save) => "Guardar",
            (Locale::Es, TextKey::Delete) => "Eliminar",
            (Locale::Es, TextKey::Open) => "Abrir",
            (Locale::Es, TextKey::Close) => "Cerrar",
            (Locale::Es, TextKey::Search) => "Buscar",
            (Locale::Es, TextKey::Settings) => "Ajustes",
            (Locale::Es, TextKey::Files) => "Archivos",
            (Locale::Es, TextKey::Terminal) => "Terminal",
            (Locale::Es, TextKey::TextEditor) => "Texto",
            (Locale::Es, TextKey::Browser) => "Navegador",
            (Locale::Es, TextKey::SignIn) => "Iniciar sesión",
            (Locale::Es, TextKey::Lock) => "Bloquear",
            (Locale::Es, TextKey::LogOut) => "Cerrar sesión",
            (Locale::Es, TextKey::Restart) => "Reiniciar",
            (Locale::Es, TextKey::ShutDown) => "Apagar",
            (Locale::Es, TextKey::Privacy) => "Privacidad",
            (Locale::Es, TextKey::Revoke) => "Revocar",
            (Locale::Es, TextKey::NoResults) => "Sin resultados",
            (Locale::Es, TextKey::ItemCount) => "Elementos",
            (Locale::Es, TextKey::WindowCount) => "Ventanas",
            (Locale::Es, TextKey::PermissionCount) => "Permisos activos",
            (Locale::Es, TextKey::WelcomeUser) => "Bienvenido",
        }
    }

    /// Format a count-pluralized key using CLDR plural rules for this catalog's locale.
    pub fn format_count(&self, key: TextKey, count: u64) -> String {
        let cat = plural_category(self.locale, count);
        match (self.locale, key, cat) {
            (Locale::En, TextKey::ItemCount, PluralCategory::One) => "1 item".to_string(),
            (Locale::En, TextKey::ItemCount, _) => format!("{count} items"),
            (Locale::En, TextKey::WindowCount, PluralCategory::One) => "1 window".to_string(),
            (Locale::En, TextKey::WindowCount, _) => format!("{count} windows"),
            (Locale::En, TextKey::PermissionCount, PluralCategory::One) => "1 active permission".to_string(),
            (Locale::En, TextKey::PermissionCount, _) => format!("{count} active permissions"),

            (Locale::Ar, TextKey::ItemCount, PluralCategory::Zero) => "لا عناصر".to_string(),
            (Locale::Ar, TextKey::ItemCount, PluralCategory::One) => "عنصر واحد".to_string(),
            (Locale::Ar, TextKey::ItemCount, PluralCategory::Two) => "عنصران".to_string(),
            (Locale::Ar, TextKey::ItemCount, PluralCategory::Few) => format!("{count} عناصر"),
            (Locale::Ar, TextKey::ItemCount, _) => format!("{count} عنصراً"),

            (Locale::Ar, TextKey::WindowCount, PluralCategory::Zero) => "لا نوافذ".to_string(),
            (Locale::Ar, TextKey::WindowCount, PluralCategory::One) => "نافذة واحدة".to_string(),
            (Locale::Ar, TextKey::WindowCount, PluralCategory::Two) => "نافذتان".to_string(),
            (Locale::Ar, TextKey::WindowCount, PluralCategory::Few) => format!("{count} نوافذ"),
            (Locale::Ar, TextKey::WindowCount, _) => format!("{count} نافذة"),

            (Locale::Ar, TextKey::PermissionCount, PluralCategory::Zero) => "لا أذونات نشطة".to_string(),
            (Locale::Ar, TextKey::PermissionCount, PluralCategory::One) => "إذن نشط واحد".to_string(),
            (Locale::Ar, TextKey::PermissionCount, PluralCategory::Two) => "إذنان نشطان".to_string(),
            (Locale::Ar, TextKey::PermissionCount, PluralCategory::Few) => format!("{count} أذونات نشطة"),
            (Locale::Ar, TextKey::PermissionCount, _) => format!("{count} إذناً نشطاً"),

            (Locale::Es, TextKey::ItemCount, PluralCategory::One) => "1 elemento".to_string(),
            (Locale::Es, TextKey::ItemCount, _) => format!("{count} elementos"),
            (Locale::Es, TextKey::WindowCount, PluralCategory::One) => "1 ventana".to_string(),
            (Locale::Es, TextKey::WindowCount, _) => format!("{count} ventanas"),
            (Locale::Es, TextKey::PermissionCount, PluralCategory::One) => "1 permiso activo".to_string(),
            (Locale::Es, TextKey::PermissionCount, _) => format!("{count} permisos activos"),

            _ => format!("{count} {}", self.get(key)),
        }
    }

    /// Format a parameterized string with one substituted argument.
    pub fn format_arg(&self, key: TextKey, arg: &str) -> String {
        match (self.locale, key) {
            (Locale::En, TextKey::WelcomeUser) => format!("Welcome, {arg}"),
            (Locale::Ar, TextKey::WelcomeUser) => format!("مرحباً، {arg}"),
            (Locale::Es, TextKey::WelcomeUser) => format!("Bienvenido, {arg}"),
            _ => format!("{}: {arg}", self.get(key)),
        }
    }
}
