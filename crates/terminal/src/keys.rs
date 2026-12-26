use alacritty_terminal::term::TermMode;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Modifiers {
    pub control: bool,
    pub alt: bool,
    pub shift: bool,
}

impl Modifiers {
    /// xterm's modifier parameter: 1 + shift(1) + alt(2) + control(4).
    fn param(self) -> u8 {
        1 + self.shift as u8 + 2 * self.alt as u8 + 4 * self.control as u8
    }
}

/// Encodes a non-text key press the way xterm does.
///
/// `key` uses GPUI key names. Returns `None` for keys that produce plain text, which
/// must arrive through the platform's text input path so that layouts, dead keys and
/// input methods work.
pub(crate) fn encode_key(key: &str, mods: Modifiers, mode: TermMode) -> Option<Vec<u8>> {
    let param = mods.param();
    let app_cursor = mode.contains(TermMode::APP_CURSOR);

    // Arrow keys, Home, End and F1-F4 end in a letter.
    let letter = |c: char, application: bool| {
        if param > 1 {
            format!("\x1b[1;{param}{c}")
        } else if application {
            format!("\x1bO{c}")
        } else {
            format!("\x1b[{c}")
        }
    };
    let tilde = |n: u8| {
        if param > 1 {
            format!("\x1b[{n};{param}~")
        } else {
            format!("\x1b[{n}~")
        }
    };
    let with_alt = |s: &str| {
        if mods.alt {
            format!("\x1b{s}")
        } else {
            s.to_owned()
        }
    };

    let seq = match key {
        "up" => letter('A', app_cursor),
        "down" => letter('B', app_cursor),
        "right" => letter('C', app_cursor),
        "left" => letter('D', app_cursor),
        "home" => letter('H', app_cursor),
        "end" => letter('F', app_cursor),
        "f1" => letter('P', true),
        "f2" => letter('Q', true),
        "f3" => letter('R', true),
        "f4" => letter('S', true),
        "insert" => tilde(2),
        "delete" => tilde(3),
        "pageup" => tilde(5),
        "pagedown" => tilde(6),
        "f5" => tilde(15),
        "f6" => tilde(17),
        "f7" => tilde(18),
        "f8" => tilde(19),
        "f9" => tilde(20),
        "f10" => tilde(21),
        "f11" => tilde(23),
        "f12" => tilde(24),
        "enter" if mode.contains(TermMode::LINE_FEED_NEW_LINE) => with_alt("\r\n"),
        "enter" => with_alt("\r"),
        "escape" => with_alt("\x1b"),
        "tab" if mods.shift => "\x1b[Z".to_owned(),
        "tab" => with_alt("\t"),
        "backspace" if mods.control => with_alt("\x08"),
        "backspace" => with_alt("\x7f"),
        "space" if mods.control => with_alt("\0"),
        _ if mods.control => with_alt(&char::from(control_byte(key)?).to_string()),
        _ if mods.alt && key.chars().count() == 1 => {
            if mods.shift {
                with_alt(&key.to_uppercase())
            } else {
                with_alt(key)
            }
        }
        _ => return None,
    };
    Some(seq.into_bytes())
}

fn control_byte(key: &str) -> Option<u8> {
    let &[b] = key.as_bytes() else { return None };
    Some(match b {
        b'a'..=b'z' => b - b'a' + 1,
        b'@' | b'2' => 0x00,
        b'[' | b'3' => 0x1b,
        b'\\' | b'4' => 0x1c,
        b']' | b'5' => 0x1d,
        b'^' | b'6' => 0x1e,
        b'_' | b'/' | b'7' | b'-' => 0x1f,
        b'?' | b'8' => 0x7f,
        _ => return None,
    })
}

/// Prepares clipboard text for the terminal.
///
/// Control characters are removed so pasted text can neither end bracketed paste early
/// nor inject escape sequences.
pub(crate) fn encode_paste(text: &str, mode: TermMode) -> Vec<u8> {
    let clean: String = text
        .replace("\r\n", "\r")
        .replace('\n', "\r")
        .chars()
        .filter(|&c| !c.is_control() || matches!(c, '\r' | '\t'))
        .collect();
    if mode.contains(TermMode::BRACKETED_PASTE) {
        format!("\x1b[200~{clean}\x1b[201~").into_bytes()
    } else {
        clean.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: Modifiers = Modifiers {
        control: false,
        alt: false,
        shift: false,
    };
    const CTRL: Modifiers = Modifiers {
        control: true,
        ..NONE
    };
    const ALT: Modifiers = Modifiers { alt: true, ..NONE };

    fn enc(key: &str, mods: Modifiers, mode: TermMode) -> Option<String> {
        encode_key(key, mods, mode).map(|b| String::from_utf8(b).expect("utf-8"))
    }

    #[test]
    fn cursor_keys_follow_application_mode_and_modifiers() {
        assert_eq!(enc("up", NONE, TermMode::NONE).as_deref(), Some("\x1b[A"));
        assert_eq!(
            enc("up", NONE, TermMode::APP_CURSOR).as_deref(),
            Some("\x1bOA")
        );
        assert_eq!(
            enc("right", CTRL, TermMode::APP_CURSOR).as_deref(),
            Some("\x1b[1;5C")
        );
    }

    #[test]
    fn control_and_alt_combinations() {
        assert_eq!(enc("c", CTRL, TermMode::NONE).as_deref(), Some("\x03"));
        assert_eq!(enc("space", CTRL, TermMode::NONE).as_deref(), Some("\0"));
        assert_eq!(enc("b", ALT, TermMode::NONE).as_deref(), Some("\x1bb"));
    }

    #[test]
    fn enter_follows_new_line_mode() {
        assert_eq!(enc("enter", NONE, TermMode::NONE).as_deref(), Some("\r"));
        let mode = TermMode::LINE_FEED_NEW_LINE;
        assert_eq!(enc("enter", NONE, mode).as_deref(), Some("\r\n"));
    }

    #[test]
    fn plain_and_non_ascii_text_is_left_to_text_input() {
        assert_eq!(enc("a", NONE, TermMode::NONE), None);
        assert_eq!(enc("ş", NONE, TermMode::NONE), None);
        assert_eq!(enc("ş", CTRL, TermMode::NONE), None);
    }

    #[test]
    fn paste_cannot_escape_bracketed_mode() {
        let out = encode_paste("ls\x1b[201~\nrm\x03", TermMode::BRACKETED_PASTE);
        assert_eq!(out, b"\x1b[200~ls[201~\rrm\x1b[201~");
        assert_eq!(encode_paste("a\r\nb", TermMode::NONE), b"a\rb");
    }
}
