pub const ICON_SIZES: [u16; 5] = [16, 20, 24, 32, 48];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SvgIcon {
    Back,
    Bell,
    Browser,
    Check,
    ChevronRight,
    Close,
    Copy,
    Expand,
    Files,
    Forward,
    Info,
    Lock,
    Minimize,
    Minus,
    Moon,
    Network,
    Plus,
    Power,
    Prism,
    Reload,
    Restore,
    Search,
    Settings,
    Shield,
    Split,
    Sun,
    Terminal,
    Text,
    Trash,
    Volume,
    VolumeMuted,
}

impl SvgIcon {
    pub const ALL: [Self; 31] = [
        Self::Back,
        Self::Bell,
        Self::Browser,
        Self::Check,
        Self::ChevronRight,
        Self::Close,
        Self::Copy,
        Self::Expand,
        Self::Files,
        Self::Forward,
        Self::Info,
        Self::Lock,
        Self::Minimize,
        Self::Minus,
        Self::Moon,
        Self::Network,
        Self::Plus,
        Self::Power,
        Self::Prism,
        Self::Reload,
        Self::Restore,
        Self::Search,
        Self::Settings,
        Self::Shield,
        Self::Split,
        Self::Sun,
        Self::Terminal,
        Self::Text,
        Self::Trash,
        Self::Volume,
        Self::VolumeMuted,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Back => "back",
            Self::Bell => "bell",
            Self::Browser => "browser",
            Self::Check => "check",
            Self::ChevronRight => "chevron-right",
            Self::Close => "close",
            Self::Copy => "copy",
            Self::Expand => "expand",
            Self::Files => "files",
            Self::Forward => "forward",
            Self::Info => "info",
            Self::Lock => "lock",
            Self::Minimize => "minimize",
            Self::Minus => "minus",
            Self::Moon => "moon",
            Self::Network => "network",
            Self::Plus => "plus",
            Self::Power => "power",
            Self::Prism => "prism",
            Self::Reload => "reload",
            Self::Restore => "restore",
            Self::Search => "search",
            Self::Settings => "settings",
            Self::Shield => "shield",
            Self::Split => "split",
            Self::Sun => "sun",
            Self::Terminal => "terminal",
            Self::Text => "text",
            Self::Trash => "trash",
            Self::Volume => "volume",
            Self::VolumeMuted => "volume-muted",
        }
    }
}

pub fn icon_mask(icon: SvgIcon, phys_px: u16) -> (u16, &'static [u8]) {
    let size_idx = if phys_px <= 18 {
        0
    } else if phys_px <= 22 {
        1
    } else if phys_px <= 28 {
        2
    } else if phys_px <= 40 {
        3
    } else {
        4
    };
    let (sz, off, len) = ICON_TABLE[icon as usize][size_idx];
    (sz, &ICON_MASKS[off..off + len])
}

static ICON_TABLE: [[(u16, usize, usize); 5]; 31] = [
    [(16, 0, 256), (20, 256, 400), (24, 656, 576), (32, 1232, 1024), (48, 2256, 2304)],
    [(16, 4560, 256), (20, 4816, 400), (24, 5216, 576), (32, 5792, 1024), (48, 6816, 2304)],
    [(16, 9120, 256), (20, 9376, 400), (24, 9776, 576), (32, 10352, 1024), (48, 11376, 2304)],
    [(16, 13680, 256), (20, 13936, 400), (24, 14336, 576), (32, 14912, 1024), (48, 15936, 2304)],
    [(16, 18240, 256), (20, 18496, 400), (24, 18896, 576), (32, 19472, 1024), (48, 20496, 2304)],
    [(16, 22800, 256), (20, 23056, 400), (24, 23456, 576), (32, 24032, 1024), (48, 25056, 2304)],
    [(16, 27360, 256), (20, 27616, 400), (24, 28016, 576), (32, 28592, 1024), (48, 29616, 2304)],
    [(16, 31920, 256), (20, 32176, 400), (24, 32576, 576), (32, 33152, 1024), (48, 34176, 2304)],
    [(16, 36480, 256), (20, 36736, 400), (24, 37136, 576), (32, 37712, 1024), (48, 38736, 2304)],
    [(16, 41040, 256), (20, 41296, 400), (24, 41696, 576), (32, 42272, 1024), (48, 43296, 2304)],
    [(16, 45600, 256), (20, 45856, 400), (24, 46256, 576), (32, 46832, 1024), (48, 47856, 2304)],
    [(16, 50160, 256), (20, 50416, 400), (24, 50816, 576), (32, 51392, 1024), (48, 52416, 2304)],
    [(16, 54720, 256), (20, 54976, 400), (24, 55376, 576), (32, 55952, 1024), (48, 56976, 2304)],
    [(16, 59280, 256), (20, 59536, 400), (24, 59936, 576), (32, 60512, 1024), (48, 61536, 2304)],
    [(16, 63840, 256), (20, 64096, 400), (24, 64496, 576), (32, 65072, 1024), (48, 66096, 2304)],
    [(16, 68400, 256), (20, 68656, 400), (24, 69056, 576), (32, 69632, 1024), (48, 70656, 2304)],
    [(16, 72960, 256), (20, 73216, 400), (24, 73616, 576), (32, 74192, 1024), (48, 75216, 2304)],
    [(16, 77520, 256), (20, 77776, 400), (24, 78176, 576), (32, 78752, 1024), (48, 79776, 2304)],
    [(16, 82080, 256), (20, 82336, 400), (24, 82736, 576), (32, 83312, 1024), (48, 84336, 2304)],
    [(16, 86640, 256), (20, 86896, 400), (24, 87296, 576), (32, 87872, 1024), (48, 88896, 2304)],
    [(16, 91200, 256), (20, 91456, 400), (24, 91856, 576), (32, 92432, 1024), (48, 93456, 2304)],
    [(16, 95760, 256), (20, 96016, 400), (24, 96416, 576), (32, 96992, 1024), (48, 98016, 2304)],
    [(16, 100320, 256), (20, 100576, 400), (24, 100976, 576), (32, 101552, 1024), (48, 102576, 2304)],
    [(16, 104880, 256), (20, 105136, 400), (24, 105536, 576), (32, 106112, 1024), (48, 107136, 2304)],
    [(16, 109440, 256), (20, 109696, 400), (24, 110096, 576), (32, 110672, 1024), (48, 111696, 2304)],
    [(16, 114000, 256), (20, 114256, 400), (24, 114656, 576), (32, 115232, 1024), (48, 116256, 2304)],
    [(16, 118560, 256), (20, 118816, 400), (24, 119216, 576), (32, 119792, 1024), (48, 120816, 2304)],
    [(16, 123120, 256), (20, 123376, 400), (24, 123776, 576), (32, 124352, 1024), (48, 125376, 2304)],
    [(16, 127680, 256), (20, 127936, 400), (24, 128336, 576), (32, 128912, 1024), (48, 129936, 2304)],
    [(16, 132240, 256), (20, 132496, 400), (24, 132896, 576), (32, 133472, 1024), (48, 134496, 2304)],
    [(16, 136800, 256), (20, 137056, 400), (24, 137456, 576), (32, 138032, 1024), (48, 139056, 2304)],
];

static ICON_MASKS: &[u8; 141360] = include_bytes!("../icons/masks.bin");
