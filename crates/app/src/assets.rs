use std::borrow::Cow;

use gpui::assets::{Assets, icon_assets};
use gpui::*;
use termirust_vault::OperatingSystem as Os;

icon_assets!(
    AppIcons,
    [
        ArrowLeftRight,
        ArrowUp,
        BookmarkPlus,
        Braces,
        Cable,
        ChevronDown,
        ChevronRight,
        CircleCheck,
        ClipboardPaste,
        CloudOff,
        Columns2,
        Copy,
        Download,
        Eye,
        File,
        FileSymlink,
        FingerprintPattern,
        Folder,
        FolderOpen,
        FolderPlus,
        FolderTree,
        Globe,
        HardDrive,
        House,
        KeyRound,
        Keyboard,
        LayoutTemplate,
        LockKeyhole,
        Pencil,
        Plus,
        Radio,
        RefreshCw,
        RotateCcw,
        Rows2,
        ScrollText,
        Search,
        Server,
        Settings,
        SquareTerminal,
        Trash,
        TriangleAlert,
        User,
        X,
    ]
);

/// The icons used by this app on top of the ones the components need.
pub struct AppAssets;

macro_rules! os_icons {
    ($($os:ident, $label:literal, $file:literal;)*) => {
        pub fn system_icon(system: Os) -> (&'static str, &'static str) {
            match system {
                $(Os::$os => ($label, concat!("os/", $file)),)*
            }
        }

        fn os_icon(path: &str) -> Option<&'static [u8]> {
            match path {
                $($file => Some(include_bytes!(concat!("icons/", $file))),)*
                _ => None,
            }
        }
    }
}

os_icons! {
    Ubuntu, "Ubuntu", "ubuntu.svg";
    Debian, "Debian", "debian.svg";
    Fedora, "Fedora", "fedora.svg";
    RedHat, "Red Hat", "redhat.svg";
    CentOs, "CentOS", "centos.svg";
    Rocky, "Rocky Linux", "rockylinux.svg";
    AlmaLinux, "AlmaLinux", "almalinux.svg";
    Arch, "Arch Linux", "archlinux.svg";
    Alpine, "Alpine Linux", "alpinelinux.svg";
    OpenSuse, "openSUSE", "opensuse.svg";
    RaspberryPi, "Raspberry Pi OS", "raspberrypi.svg";
    Amazon, "Amazon Linux", "amazon.svg";
    Linux, "Linux", "linux.svg";
    FreeBsd, "FreeBSD", "freebsd.svg";
    MacOs, "macOS", "apple.svg";
    Windows, "Windows", "windows.svg";
}

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if let Some(name) = path.strip_prefix("os/") {
            return Ok(os_icon(name).map(Cow::Borrowed));
        }
        match AppIcons.load(path)? {
            Some(icon) => Ok(Some(icon)),
            None => Assets.load(path),
        }
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut paths = AppIcons.list(path)?;
        paths.extend(Assets.list(path)?);
        Ok(paths)
    }
}
