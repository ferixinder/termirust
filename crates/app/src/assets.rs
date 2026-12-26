use std::borrow::Cow;

use gpui::assets::{Assets, icon_assets};
use gpui::*;

icon_assets!(
    AppIcons,
    [
        ArrowLeftRight,
        Braces,
        ChevronDown,
        ChevronRight,
        Columns2,
        Download,
        FingerprintPattern,
        Folder,
        FolderOpen,
        Globe,
        KeyRound,
        LockKeyhole,
        Plus,
        Radio,
        Rows2,
        ScrollText,
        Search,
        Server,
        Settings,
        SquareTerminal,
        User,
        X,
    ]
);

/// The icons used by this app on top of the ones the components need.
pub struct AppAssets;

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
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
