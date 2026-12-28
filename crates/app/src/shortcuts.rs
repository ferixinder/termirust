//! Customizable keyboard shortcuts, validation, conflict detection and live keymap updates.

use std::collections::BTreeMap;
use std::rc::Rc;

use gpui::{
    Action, App, Global, KeyBinding, KeyBindingContextPredicate, Keystroke, Modifiers,
    OperatingSystem,
};
use termirust_i18n::Msg;

use crate::{settings, terminal_view, workspace};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShortcutGroup {
    Workspace,
    Terminal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShortcutAction {
    OpenPalette,
    NewTerminal,
    CloseTab,
    SplitRight,
    SplitDown,
    NextPane,
    ToggleBroadcast,
    TogglePanel,
    OpenSettings,
    Copy,
    FontLarger,
    FontSmaller,
    FontReset,
    FindTerminal,
    Paste,
    FocusSuggestions,
    PageUp,
    PageDown,
}

impl ShortcutAction {
    pub const ALL: [Self; 18] = [
        Self::OpenPalette,
        Self::NewTerminal,
        Self::CloseTab,
        Self::SplitRight,
        Self::SplitDown,
        Self::NextPane,
        Self::ToggleBroadcast,
        Self::TogglePanel,
        Self::OpenSettings,
        Self::Copy,
        Self::FontLarger,
        Self::FontSmaller,
        Self::FontReset,
        Self::FindTerminal,
        Self::Paste,
        Self::FocusSuggestions,
        Self::PageUp,
        Self::PageDown,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::OpenPalette => "open_palette",
            Self::NewTerminal => "new_terminal",
            Self::CloseTab => "close_tab",
            Self::SplitRight => "split_right",
            Self::SplitDown => "split_down",
            Self::NextPane => "next_pane",
            Self::ToggleBroadcast => "toggle_broadcast",
            Self::TogglePanel => "toggle_panel",
            Self::OpenSettings => "open_settings",
            Self::Copy => "copy",
            Self::FontLarger => "font-larger",
            Self::FontSmaller => "font-smaller",
            Self::FontReset => "font-reset",
            Self::FindTerminal => "find-terminal",
            Self::Paste => "paste",
            Self::FocusSuggestions => "focus_suggestions",
            Self::PageUp => "page_up",
            Self::PageDown => "page_down",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|action| action.id() == id)
    }

    pub fn group(self) -> ShortcutGroup {
        match self {
            Self::OpenPalette
            | Self::NewTerminal
            | Self::CloseTab
            | Self::SplitRight
            | Self::SplitDown
            | Self::NextPane
            | Self::ToggleBroadcast
            | Self::TogglePanel
            | Self::OpenSettings => ShortcutGroup::Workspace,
            Self::FontLarger
            | Self::FontSmaller
            | Self::FontReset
            | Self::FindTerminal
            | Self::Copy
            | Self::Paste
            | Self::FocusSuggestions
            | Self::PageUp
            | Self::PageDown => ShortcutGroup::Terminal,
        }
    }

    pub fn title(self) -> Msg {
        match self {
            Self::OpenPalette => Msg::Palette,
            Self::NewTerminal => Msg::TabNewTerminal,
            Self::CloseTab => Msg::TabClose,
            Self::SplitRight => Msg::SplitRight,
            Self::SplitDown => Msg::SplitDown,
            Self::NextPane => Msg::ShortcutNextPane,
            Self::ToggleBroadcast => Msg::Broadcast,
            Self::TogglePanel => Msg::ShortcutTogglePanel,
            Self::OpenSettings => Msg::NavSettings,
            Self::Copy => Msg::ShortcutCopy,
            Self::FontLarger => Msg::FontLarger,
            Self::FontSmaller => Msg::FontSmaller,
            Self::FontReset => Msg::FontReset,
            Self::FindTerminal => Msg::FindTerminal,
            Self::Paste => Msg::ShortcutPaste,
            Self::FocusSuggestions => Msg::ShortcutFocusSuggestions,
            Self::PageUp => Msg::ShortcutPageUp,
            Self::PageDown => Msg::ShortcutPageDown,
        }
    }

    pub fn default_binding(self, os: OperatingSystem) -> &'static str {
        let mac = os == OperatingSystem::Mac;
        match self {
            // Non-macOS avoids plain Ctrl combinations that shells use themselves.
            Self::OpenPalette => {
                if mac {
                    "cmd-k"
                } else {
                    "ctrl-shift-p"
                }
            }
            Self::NewTerminal => {
                if mac {
                    "cmd-t"
                } else {
                    "ctrl-shift-t"
                }
            }
            Self::CloseTab => {
                if mac {
                    "cmd-w"
                } else {
                    "ctrl-shift-w"
                }
            }
            Self::SplitRight => {
                if mac {
                    "cmd-d"
                } else {
                    "ctrl-shift-d"
                }
            }
            Self::SplitDown => {
                if mac {
                    "cmd-shift-d"
                } else {
                    "ctrl-shift-s"
                }
            }
            Self::NextPane => {
                if mac {
                    "cmd-]"
                } else {
                    "ctrl-shift-n"
                }
            }
            Self::ToggleBroadcast => {
                if mac {
                    "cmd-shift-i"
                } else {
                    "ctrl-shift-i"
                }
            }
            Self::TogglePanel => {
                if mac {
                    "cmd-b"
                } else {
                    "ctrl-shift-b"
                }
            }
            Self::OpenSettings => {
                if mac {
                    "cmd-,"
                } else {
                    "ctrl-,"
                }
            }
            Self::Copy => {
                if mac {
                    "cmd-c"
                } else {
                    "ctrl-shift-c"
                }
            }
            Self::FontLarger => {
                if mac {
                    "cmd-+"
                } else {
                    "ctrl-+"
                }
            }
            Self::FontSmaller => {
                if mac {
                    "cmd--"
                } else {
                    "ctrl--"
                }
            }
            Self::FontReset => {
                if mac {
                    "cmd-0"
                } else {
                    "ctrl-0"
                }
            }
            Self::FindTerminal => {
                if mac {
                    "cmd-f"
                } else {
                    "ctrl-shift-f"
                }
            }
            Self::Paste => {
                if mac {
                    "cmd-v"
                } else {
                    "ctrl-shift-v"
                }
            }
            Self::FocusSuggestions => "ctrl-shift-space",
            Self::PageUp => "shift-pageup",
            Self::PageDown => "shift-pagedown",
        }
    }

    fn context(self) -> &'static str {
        match self.group() {
            ShortcutGroup::Workspace => workspace::CONTEXT,
            ShortcutGroup::Terminal => terminal_view::CONTEXT,
        }
    }

    fn boxed_action(self) -> Box<dyn Action> {
        match self {
            Self::OpenPalette => Box::new(workspace::OpenPalette),
            Self::NewTerminal => Box::new(workspace::NewTerminal),
            Self::CloseTab => Box::new(workspace::CloseTab),
            Self::SplitRight => Box::new(workspace::SplitRight),
            Self::SplitDown => Box::new(workspace::SplitDown),
            Self::NextPane => Box::new(workspace::NextPane),
            Self::ToggleBroadcast => Box::new(workspace::ToggleBroadcast),
            Self::TogglePanel => Box::new(workspace::TogglePanel),
            Self::OpenSettings => Box::new(workspace::OpenSettings),
            Self::Copy => Box::new(terminal_view::Copy),
            Self::FontLarger => Box::new(terminal_view::FontLarger),
            Self::FontSmaller => Box::new(terminal_view::FontSmaller),
            Self::FontReset => Box::new(terminal_view::FontReset),
            Self::FindTerminal => Box::new(terminal_view::FindTerminal),
            Self::Paste => Box::new(terminal_view::Paste),
            Self::FocusSuggestions => Box::new(terminal_view::FocusSuggestions),
            Self::PageUp => Box::new(terminal_view::PageUp),
            Self::PageDown => Box::new(terminal_view::PageDown),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectReason {
    /// Only a modifier key was pressed; wait for a main key.
    ModifierOnly,
    /// Would break typing or shell input (plain letters, Enter, Tab, AltGr characters, etc.).
    Unusable,
}

fn is_function_key(key: &str) -> bool {
    key.strip_prefix('f')
        .and_then(|num| num.parse::<u8>().ok())
        .is_some_and(|num| (1..=24).contains(&num))
}

/// Checks whether `keystroke` can be assigned as a shortcut without breaking typing or shells.
pub fn validate_keystroke(
    keystroke: &Keystroke,
    prefer_character_input: bool,
) -> Result<Keystroke, RejectReason> {
    if keystroke.key.is_empty() || keystroke.is_modifier_key() {
        return Err(RejectReason::ModifierOnly);
    }
    if keystroke.key.chars().any(char::is_whitespace) {
        return Err(RejectReason::Unusable);
    }
    if prefer_character_input {
        return Err(RejectReason::Unusable);
    }
    // AltGr on Windows/Linux (Ctrl+Alt) and Option on macOS can type characters.
    let alt_gr =
        keystroke.modifiers.control && keystroke.modifiers.alt && keystroke.key_char.is_some();
    let option_char = cfg!(target_os = "macos")
        && keystroke.modifiers.alt
        && !keystroke.modifiers.control
        && !keystroke.modifiers.platform
        && keystroke.key_char.is_some();
    if alt_gr || option_char {
        return Err(RejectReason::Unusable);
    }

    // Other letters keep their case: with Shift, `ş` arrives as `Ş` without the modifier.
    let key = keystroke.key.to_ascii_lowercase();
    let mods = keystroke.modifiers;
    let has_command = mods.control || mods.alt || mods.platform;
    let is_shift_nav = mods.shift
        && matches!(
            key.as_str(),
            "pageup" | "pagedown" | "home" | "end" | "insert"
        );
    if !has_command && !is_function_key(&key) && !is_shift_nav {
        return Err(RejectReason::Unusable);
    }

    Ok(Keystroke {
        modifiers: mods,
        key,
        key_char: None,
    })
}

pub fn parse_shortcut(raw: &str, os: OperatingSystem) -> Result<Keystroke, RejectReason> {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return Err(RejectReason::Unusable);
    }
    let parsed = Keystroke::parse_with_os(raw, os).map_err(|_| RejectReason::Unusable)?;
    validate_keystroke(&parsed, false)
}

/// Formats a keystroke for buttons and hints.
pub fn format_shortcut(keystroke: &Keystroke, os: OperatingSystem) -> String {
    let mut out = String::new();
    let mut mods = keystroke.modifiers;
    let mut chars = keystroke.key.chars();
    if let (Some(letter), None) = (chars.next(), chars.next()) {
        mods.shift |= !letter.is_ascii() && letter.is_uppercase();
    }
    if os == OperatingSystem::Mac {
        if mods.control {
            out.push('⌃');
        }
        if mods.alt {
            out.push('⌥');
        }
        if mods.shift {
            out.push('⇧');
        }
        if mods.platform {
            out.push('⌘');
        }
    } else {
        if mods.control {
            out.push_str("Ctrl+");
        }
        if mods.alt {
            out.push_str("Alt+");
        }
        if mods.shift {
            out.push_str("Shift+");
        }
        if mods.platform {
            out.push_str(if os == OperatingSystem::Windows {
                "Win+"
            } else {
                "Super+"
            });
        }
    }
    if mods.function {
        out.push_str("Fn+");
    }
    out.push_str(&format_key_name(&keystroke.key));
    out
}

fn format_key_name(key: &str) -> String {
    match key {
        "space" => "Space".into(),
        "pageup" => "PageUp".into(),
        "pagedown" => "PageDown".into(),
        "home" => "Home".into(),
        "end" => "End".into(),
        "insert" => "Insert".into(),
        "delete" => "Delete".into(),
        "backspace" => "Backspace".into(),
        "enter" => "Enter".into(),
        "tab" => "Tab".into(),
        "escape" => "Esc".into(),
        "up" => "Up".into(),
        "down" => "Down".into(),
        "left" => "Left".into(),
        "right" => "Right".into(),
        k if is_function_key(k) => k.to_ascii_uppercase(),
        k if k.chars().count() == 1 => k.to_uppercase(),
        k => k.to_owned(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutMap {
    os: OperatingSystem,
    /// Only valid overrides that differ from each action's default.
    overrides: BTreeMap<ShortcutAction, Keystroke>,
}

impl ShortcutMap {
    pub fn from_settings(raw: &BTreeMap<String, String>, os: OperatingSystem) -> Self {
        let mut map = Self {
            os,
            overrides: BTreeMap::new(),
        };
        for (id, value) in raw {
            let Some(action) = ShortcutAction::from_id(id) else {
                continue;
            };
            if let Ok(keystroke) = parse_shortcut(value, os)
                && keystroke != map.default_keystroke(action)
            {
                map.overrides.insert(action, keystroke);
            }
        }
        map
    }

    pub fn to_settings(&self) -> BTreeMap<String, String> {
        self.overrides
            .iter()
            .map(|(action, ks)| (action.id().to_owned(), ks.unparse(self.os)))
            .collect()
    }

    fn default_keystroke(&self, action: ShortcutAction) -> Keystroke {
        let raw = action.default_binding(self.os);
        parse_shortcut(raw, self.os).unwrap_or_else(|_| Keystroke {
            modifiers: Modifiers::control_shift(),
            key: "p".into(),
            key_char: None,
        })
    }

    pub fn binding(&self, action: ShortcutAction) -> Keystroke {
        self.overrides
            .get(&action)
            .cloned()
            .unwrap_or_else(|| self.default_keystroke(action))
    }

    pub fn binding_str(&self, action: ShortcutAction) -> String {
        self.binding(action).unparse(self.os)
    }

    pub fn display(&self, action: ShortcutAction) -> String {
        format_shortcut(&self.binding(action), self.os)
    }

    pub fn is_custom(&self, action: ShortcutAction) -> bool {
        self.overrides.contains_key(&action)
    }

    pub fn has_custom(&self) -> bool {
        !self.overrides.is_empty()
    }

    pub fn set(
        &mut self,
        action: ShortcutAction,
        keystroke: &Keystroke,
        prefer_character_input: bool,
    ) -> Result<(), RejectReason> {
        let valid = validate_keystroke(keystroke, prefer_character_input)?;
        if valid == self.default_keystroke(action) {
            self.overrides.remove(&action);
        } else {
            self.overrides.insert(action, valid);
        }
        Ok(())
    }

    pub fn reset(&mut self, action: ShortcutAction) {
        self.overrides.remove(&action);
    }

    pub fn reset_all(&mut self) {
        self.overrides.clear();
    }

    /// Other actions that currently use the exact same keystroke as `action`.
    pub fn conflicts_for(&self, action: ShortcutAction) -> Vec<ShortcutAction> {
        let mine = self.binding(action);
        ShortcutAction::ALL
            .into_iter()
            .filter(|&other| other != action && self.binding(other) == mine)
            .collect()
    }

    pub fn has_conflicts(&self) -> bool {
        ShortcutAction::ALL
            .into_iter()
            .any(|action| !self.conflicts_for(action).is_empty())
    }

    pub fn uses_keystroke(&self, target: &Keystroke) -> bool {
        ShortcutAction::ALL
            .into_iter()
            .any(|action| &self.binding(action) == target)
    }
}

struct Current(ShortcutMap);

impl Global for Current {}

pub fn init(cx: &mut App) {
    let os = cx.platform_info().os;
    let map = ShortcutMap::from_settings(&settings::settings(cx).shortcuts, os);
    cx.set_global(Current(map));
    apply_keymap(cx);
}

pub fn current(cx: &App) -> &ShortcutMap {
    &cx.global::<Current>().0
}

pub fn display(action: ShortcutAction, cx: &App) -> String {
    current(cx).display(action)
}

pub fn set(
    action: ShortcutAction,
    keystroke: &Keystroke,
    prefer_character_input: bool,
    cx: &mut App,
) -> Result<(), RejectReason> {
    cx.global_mut::<Current>()
        .0
        .set(action, keystroke, prefer_character_input)?;
    persist_and_apply(cx);
    Ok(())
}

pub fn reset(action: ShortcutAction, cx: &mut App) {
    cx.global_mut::<Current>().0.reset(action);
    persist_and_apply(cx);
}

pub fn reset_all(cx: &mut App) {
    cx.global_mut::<Current>().0.reset_all();
    persist_and_apply(cx);
}

fn persist_and_apply(cx: &mut App) {
    let saved = cx.global::<Current>().0.to_settings();
    settings::update(cx, |s| s.shortcuts = saved);
    apply_keymap(cx);
}

fn apply_keymap(cx: &mut App) {
    let preserved: Vec<KeyBinding> = cx
        .key_bindings()
        .borrow()
        .bindings()
        .filter(|binding| {
            let name = binding.action().name();
            !name.starts_with("workspace::") && !name.starts_with("terminal::")
        })
        .cloned()
        .collect();

    let map = cx.global::<Current>().0.clone();
    let mut bindings = Vec::with_capacity(ShortcutAction::ALL.len() + 3);

    // The window uses Tab to move focus, which shells need for completion.
    bindings.push(KeyBinding::new(
        "tab",
        terminal_view::SendTab,
        Some(terminal_view::CONTEXT),
    ));
    bindings.push(KeyBinding::new(
        "shift-tab",
        terminal_view::SendBacktab,
        Some(terminal_view::CONTEXT),
    ));

    if !map.is_custom(ShortcutAction::FontLarger) {
        let mac = map.os == OperatingSystem::Mac;
        for key in [
            if mac { "cmd-=" } else { "ctrl-=" },
            if mac { "cmd-add" } else { "ctrl-add" },
        ] {
            if let Ok(k) = parse_shortcut(key, map.os)
                && !map.uses_keystroke(&k)
            {
                bindings.push(KeyBinding::new(
                    key,
                    terminal_view::FontLarger,
                    Some(terminal_view::CONTEXT),
                ));
            }
        }
    }
    // Keep Shift+Insert as a secondary Paste shortcut unless the user assigned it elsewhere.
    let shift_insert = Keystroke {
        modifiers: Modifiers::shift(),
        key: "insert".into(),
        key_char: None,
    };
    if !map.uses_keystroke(&shift_insert) {
        bindings.push(KeyBinding::new(
            "shift-insert",
            terminal_view::Paste,
            Some(terminal_view::CONTEXT),
        ));
    }

    for action in ShortcutAction::ALL {
        let keystroke = map.binding_str(action);
        let context = KeyBindingContextPredicate::parse(action.context())
            .ok()
            .map(Rc::new);
        // Defaults such as Cmd+] move to a reachable key on other macOS layouts.
        // A recorded shortcut is already the key that was pressed.
        let adapt = cfg!(target_os = "macos") && !map.is_custom(action);
        if let Ok(binding) =
            KeyBinding::load(&keystroke, action.boxed_action(), context, adapt, None, cx)
        {
            bindings.push(binding);
        }
    }

    cx.clear_key_bindings();
    cx.bind_keys(preserved);
    cx.bind_keys(bindings);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_defaults_are_valid_and_conflict_free_on_every_os() {
        for os in [
            OperatingSystem::Windows,
            OperatingSystem::Linux,
            OperatingSystem::Mac,
        ] {
            let map = ShortcutMap::from_settings(&BTreeMap::new(), os);
            for action in ShortcutAction::ALL {
                let raw = action.default_binding(os);
                assert!(parse_shortcut(raw, os).is_ok(), "{os:?} {action:?}: {raw}");
            }
            assert!(!map.has_conflicts(), "default conflicts on {os:?}");
        }
    }

    #[test]
    fn shifted_letters_outside_ascii_stay_distinct() {
        let os = OperatingSystem::Windows;
        let pressed = |key: &str| Keystroke {
            modifiers: Modifiers::control(),
            key: key.into(),
            key_char: None,
        };
        let shifted = validate_keystroke(&pressed("Ş"), false).expect("usable");
        let plain = validate_keystroke(&pressed("ş"), false).expect("usable");
        assert_ne!(shifted, plain);
        assert_eq!(format_shortcut(&shifted, os), "Ctrl+Shift+Ş");
        assert_eq!(format_shortcut(&plain, os), "Ctrl+Ş");
        // Still the pressed key after a restart.
        assert_eq!(parse_shortcut(&shifted.unparse(os), os), Ok(shifted));
    }

    #[test]
    fn unusable_combinations_are_refused() {
        let os = OperatingSystem::Windows;
        for bad in [
            "",
            "a",
            "A",
            "shift-a",
            "1",
            ",",
            "space",
            "shift-space",
            "enter",
            "shift-enter",
            "tab",
            "shift-tab",
            "escape",
            "backspace",
            "delete",
            "up",
            "down",
            "left",
            "right",
            "shift-left",
            "pageup",
            "home",
            "ctrl",
            "shift",
            "alt",
            "ctrl-a b",
        ] {
            assert!(
                parse_shortcut(bad, os).is_err(),
                "expected {bad:?} to be refused"
            );
        }

        // AltGr character input (Ctrl+Alt with key_char) is refused too.
        let alt_gr = Keystroke {
            modifiers: Modifiers {
                control: true,
                alt: true,
                ..Modifiers::none()
            },
            key: "q".into(),
            key_char: Some("@".into()),
        };
        assert_eq!(
            validate_keystroke(&alt_gr, false),
            Err(RejectReason::Unusable)
        );
        assert_eq!(
            validate_keystroke(
                &Keystroke::parse_with_os("ctrl-shift-k", os).expect("valid"),
                true
            ),
            Err(RejectReason::Unusable)
        );
    }

    #[test]
    fn valid_combinations_are_accepted() {
        let os = OperatingSystem::Windows;
        for good in [
            "ctrl-shift-k",
            "alt-t",
            "ctrl-,",
            "ctrl-tab",
            "shift-pageup",
            "shift-pagedown",
            "shift-home",
            "f2",
            "shift-f5",
            "ctrl-alt-p",
        ] {
            assert!(
                parse_shortcut(good, os).is_ok(),
                "expected {good:?} to be accepted"
            );
        }
    }

    #[test]
    fn conflicts_and_resets_work_across_workspace_and_terminal() {
        let os = OperatingSystem::Windows;
        let mut map = ShortcutMap::from_settings(&BTreeMap::new(), os);
        assert!(!map.has_custom());
        assert!(!map.has_conflicts());

        // Assign OpenPalette's default to Copy (different contexts still conflict in a terminal).
        let palette_key = map.binding(ShortcutAction::OpenPalette);
        map.set(ShortcutAction::Copy, &palette_key, false)
            .expect("accepted");
        assert!(map.is_custom(ShortcutAction::Copy));
        assert!(map.has_conflicts());
        assert_eq!(
            map.conflicts_for(ShortcutAction::Copy),
            vec![ShortcutAction::OpenPalette]
        );
        assert_eq!(
            map.conflicts_for(ShortcutAction::OpenPalette),
            vec![ShortcutAction::Copy]
        );

        // Customize a second shortcut with no conflict.
        let alt_t = parse_shortcut("alt-t", os).expect("alt-t");
        map.set(ShortcutAction::NewTerminal, &alt_t, false)
            .expect("accepted");
        assert!(map.is_custom(ShortcutAction::NewTerminal));

        // Resetting one shortcut resolves the conflict and leaves the other override intact.
        map.reset(ShortcutAction::Copy);
        assert!(!map.is_custom(ShortcutAction::Copy));
        assert!(!map.has_conflicts());
        assert!(map.is_custom(ShortcutAction::NewTerminal));

        // Round-trip through settings.json representation ignores invalid entries.
        let mut saved = map.to_settings();
        saved.insert("unknown_action".into(), "ctrl-shift-x".into());
        saved.insert("close_tab".into(), "a".into());
        let reloaded = ShortcutMap::from_settings(&saved, os);
        assert_eq!(reloaded, map);

        // Reset all restores everything.
        map.reset_all();
        assert!(!map.has_custom());
        assert_eq!(
            map.binding(ShortcutAction::NewTerminal),
            parse_shortcut("ctrl-shift-t", os).expect("default")
        );
    }
}
