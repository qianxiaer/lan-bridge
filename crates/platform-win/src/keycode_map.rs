use lan_bridge_protocol::KeyCode;

/// Windows 虚拟键码与跨平台 `KeyCode` 的映射（包含扩展键标志）
pub fn keycode_to_vk(code: KeyCode) -> (u16, bool) {
    match code {
        KeyCode::KeyA => (0x41, false),
        KeyCode::KeyB => (0x42, false),
        KeyCode::KeyC => (0x43, false),
        KeyCode::KeyD => (0x44, false),
        KeyCode::KeyE => (0x45, false),
        KeyCode::KeyF => (0x46, false),
        KeyCode::KeyG => (0x47, false),
        KeyCode::KeyH => (0x48, false),
        KeyCode::KeyI => (0x49, false),
        KeyCode::KeyJ => (0x4A, false),
        KeyCode::KeyK => (0x4B, false),
        KeyCode::KeyL => (0x4C, false),
        KeyCode::KeyM => (0x4D, false),
        KeyCode::KeyN => (0x4E, false),
        KeyCode::KeyO => (0x4F, false),
        KeyCode::KeyP => (0x50, false),
        KeyCode::KeyQ => (0x51, false),
        KeyCode::KeyR => (0x52, false),
        KeyCode::KeyS => (0x53, false),
        KeyCode::KeyT => (0x54, false),
        KeyCode::KeyU => (0x55, false),
        KeyCode::KeyV => (0x56, false),
        KeyCode::KeyW => (0x57, false),
        KeyCode::KeyX => (0x58, false),
        KeyCode::KeyY => (0x59, false),
        KeyCode::KeyZ => (0x5A, false),

        KeyCode::Digit0 => (0x30, false),
        KeyCode::Digit1 => (0x31, false),
        KeyCode::Digit2 => (0x32, false),
        KeyCode::Digit3 => (0x33, false),
        KeyCode::Digit4 => (0x34, false),
        KeyCode::Digit5 => (0x35, false),
        KeyCode::Digit6 => (0x36, false),
        KeyCode::Digit7 => (0x37, false),
        KeyCode::Digit8 => (0x38, false),
        KeyCode::Digit9 => (0x39, false),

        KeyCode::F1 => (0x70, false),
        KeyCode::F2 => (0x71, false),
        KeyCode::F3 => (0x72, false),
        KeyCode::F4 => (0x73, false),
        KeyCode::F5 => (0x74, false),
        KeyCode::F6 => (0x75, false),
        KeyCode::F7 => (0x76, false),
        KeyCode::F8 => (0x77, false),
        KeyCode::F9 => (0x78, false),
        KeyCode::F10 => (0x79, false),
        KeyCode::F11 => (0x7A, false),
        KeyCode::F12 => (0x7B, false),
        KeyCode::F13 => (0x7C, false),
        KeyCode::F14 => (0x7D, false),
        KeyCode::F15 => (0x7E, false),
        KeyCode::F16 => (0x7F, false),
        KeyCode::F17 => (0x80, false),
        KeyCode::F18 => (0x81, false),
        KeyCode::F19 => (0x82, false),
        KeyCode::F20 => (0x83, false),
        KeyCode::F21 => (0x84, false),
        KeyCode::F22 => (0x85, false),
        KeyCode::F23 => (0x86, false),
        KeyCode::F24 => (0x87, false),

        KeyCode::ControlLeft => (0xA2, false),
        KeyCode::ControlRight => (0xA3, true),
        KeyCode::ShiftLeft => (0xA0, false),
        KeyCode::ShiftRight => (0xA1, false),
        KeyCode::AltLeft => (0xA4, false),
        KeyCode::AltRight => (0xA5, true),
        KeyCode::MetaLeft => (0x5B, true),
        KeyCode::MetaRight => (0x5C, true),

        KeyCode::Enter => (0x0D, false),
        KeyCode::Escape => (0x1B, false),
        KeyCode::Backspace => (0x08, false),
        KeyCode::Tab => (0x09, false),
        KeyCode::Space => (0x20, false),
        KeyCode::CapsLock => (0x14, false),
        KeyCode::NumLock => (0x90, true),
        KeyCode::ScrollLock => (0x91, false),
        KeyCode::PrintScreen => (0x2C, true),
        KeyCode::Pause => (0x13, false),
        KeyCode::Insert => (0x2D, true),
        KeyCode::Delete => (0x2E, true),
        KeyCode::Home => (0x24, true),
        KeyCode::End => (0x23, true),
        KeyCode::PageUp => (0x21, true),
        KeyCode::PageDown => (0x22, true),

        KeyCode::ArrowUp => (0x26, true),
        KeyCode::ArrowDown => (0x28, true),
        KeyCode::ArrowLeft => (0x25, true),
        KeyCode::ArrowRight => (0x27, true),

        KeyCode::Minus => (0xBD, false),
        KeyCode::Equal => (0xBB, false),
        KeyCode::BracketLeft => (0xDB, false),
        KeyCode::BracketRight => (0xDD, false),
        KeyCode::Backslash => (0xDC, false),
        KeyCode::Semicolon => (0xBA, false),
        KeyCode::Quote => (0xDE, false),
        KeyCode::Backquote => (0xC0, false),
        KeyCode::Comma => (0xBC, false),
        KeyCode::Period => (0xBE, false),
        KeyCode::Slash => (0xBF, false),

        KeyCode::Numpad0 => (0x60, false),
        KeyCode::Numpad1 => (0x61, false),
        KeyCode::Numpad2 => (0x62, false),
        KeyCode::Numpad3 => (0x63, false),
        KeyCode::Numpad4 => (0x64, false),
        KeyCode::Numpad5 => (0x65, false),
        KeyCode::Numpad6 => (0x66, false),
        KeyCode::Numpad7 => (0x67, false),
        KeyCode::Numpad8 => (0x68, false),
        KeyCode::Numpad9 => (0x69, false),
        KeyCode::NumpadAdd => (0x6B, false),
        KeyCode::NumpadSubtract => (0x6D, false),
        KeyCode::NumpadMultiply => (0x6A, false),
        KeyCode::NumpadDivide => (0x6F, true),
        KeyCode::NumpadDecimal => (0x6E, false),
        KeyCode::NumpadEnter => (0x0D, true),
    }
}

/// 将 Windows `vkCode` 与 `flags` (`LLKHF_EXTENDED = 0x01`) 转换为跨平台 `KeyCode`
pub fn vk_to_keycode(vk: u32, extended: bool) -> Option<KeyCode> {
    let code = match vk {
        0x41 => KeyCode::KeyA,
        0x42 => KeyCode::KeyB,
        0x43 => KeyCode::KeyC,
        0x44 => KeyCode::KeyD,
        0x45 => KeyCode::KeyE,
        0x46 => KeyCode::KeyF,
        0x47 => KeyCode::KeyG,
        0x48 => KeyCode::KeyH,
        0x49 => KeyCode::KeyI,
        0x4A => KeyCode::KeyJ,
        0x4B => KeyCode::KeyK,
        0x4C => KeyCode::KeyL,
        0x4D => KeyCode::KeyM,
        0x4E => KeyCode::KeyN,
        0x4F => KeyCode::KeyO,
        0x50 => KeyCode::KeyP,
        0x51 => KeyCode::KeyQ,
        0x52 => KeyCode::KeyR,
        0x53 => KeyCode::KeyS,
        0x54 => KeyCode::KeyT,
        0x55 => KeyCode::KeyU,
        0x56 => KeyCode::KeyV,
        0x57 => KeyCode::KeyW,
        0x58 => KeyCode::KeyX,
        0x59 => KeyCode::KeyY,
        0x5A => KeyCode::KeyZ,

        0x30 => KeyCode::Digit0,
        0x31 => KeyCode::Digit1,
        0x32 => KeyCode::Digit2,
        0x33 => KeyCode::Digit3,
        0x34 => KeyCode::Digit4,
        0x35 => KeyCode::Digit5,
        0x36 => KeyCode::Digit6,
        0x37 => KeyCode::Digit7,
        0x38 => KeyCode::Digit8,
        0x39 => KeyCode::Digit9,

        0x70 => KeyCode::F1,
        0x71 => KeyCode::F2,
        0x72 => KeyCode::F3,
        0x73 => KeyCode::F4,
        0x74 => KeyCode::F5,
        0x75 => KeyCode::F6,
        0x76 => KeyCode::F7,
        0x77 => KeyCode::F8,
        0x78 => KeyCode::F9,
        0x79 => KeyCode::F10,
        0x7A => KeyCode::F11,
        0x7B => KeyCode::F12,
        0x7C => KeyCode::F13,
        0x7D => KeyCode::F14,
        0x7E => KeyCode::F15,
        0x7F => KeyCode::F16,
        0x80 => KeyCode::F17,
        0x81 => KeyCode::F18,
        0x82 => KeyCode::F19,
        0x83 => KeyCode::F20,
        0x84 => KeyCode::F21,
        0x85 => KeyCode::F22,
        0x86 => KeyCode::F23,
        0x87 => KeyCode::F24,

        0xA2 => KeyCode::ControlLeft,
        0xA3 => KeyCode::ControlRight,
        0x11 => {
            if extended {
                KeyCode::ControlRight
            } else {
                KeyCode::ControlLeft
            }
        }
        0xA0 => KeyCode::ShiftLeft,
        0xA1 => KeyCode::ShiftRight,
        0x10 => KeyCode::ShiftLeft,
        0xA4 => KeyCode::AltLeft,
        0xA5 => KeyCode::AltRight,
        0x12 => {
            if extended {
                KeyCode::AltRight
            } else {
                KeyCode::AltLeft
            }
        }
        0x5B => KeyCode::MetaLeft,
        0x5C => KeyCode::MetaRight,

        0x0D => {
            if extended {
                KeyCode::NumpadEnter
            } else {
                KeyCode::Enter
            }
        }
        0x1B => KeyCode::Escape,
        0x08 => KeyCode::Backspace,
        0x09 => KeyCode::Tab,
        0x20 => KeyCode::Space,
        0x14 => KeyCode::CapsLock,
        0x90 => KeyCode::NumLock,
        0x91 => KeyCode::ScrollLock,
        0x2C => KeyCode::PrintScreen,
        0x13 => KeyCode::Pause,
        0x2D => KeyCode::Insert,
        0x2E => KeyCode::Delete,
        0x24 => KeyCode::Home,
        0x23 => KeyCode::End,
        0x21 => KeyCode::PageUp,
        0x22 => KeyCode::PageDown,

        0x26 => KeyCode::ArrowUp,
        0x28 => KeyCode::ArrowDown,
        0x25 => KeyCode::ArrowLeft,
        0x27 => KeyCode::ArrowRight,

        0xBD => KeyCode::Minus,
        0xBB => KeyCode::Equal,
        0xDB => KeyCode::BracketLeft,
        0xDD => KeyCode::BracketRight,
        0xDC => KeyCode::Backslash,
        0xBA => KeyCode::Semicolon,
        0xDE => KeyCode::Quote,
        0xC0 => KeyCode::Backquote,
        0xBC => KeyCode::Comma,
        0xBE => KeyCode::Period,
        0xBF => KeyCode::Slash,

        0x60 => KeyCode::Numpad0,
        0x61 => KeyCode::Numpad1,
        0x62 => KeyCode::Numpad2,
        0x63 => KeyCode::Numpad3,
        0x64 => KeyCode::Numpad4,
        0x65 => KeyCode::Numpad5,
        0x66 => KeyCode::Numpad6,
        0x67 => KeyCode::Numpad7,
        0x68 => KeyCode::Numpad8,
        0x69 => KeyCode::Numpad9,
        0x6B => KeyCode::NumpadAdd,
        0x6D => KeyCode::NumpadSubtract,
        0x6A => KeyCode::NumpadMultiply,
        0x6F => KeyCode::NumpadDivide,
        0x6E => KeyCode::NumpadDecimal,
        _ => return None,
    };
    Some(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_common_keys() {
        let keys = [
            KeyCode::KeyA,
            KeyCode::KeyZ,
            KeyCode::Digit0,
            KeyCode::Digit9,
            KeyCode::F1,
            KeyCode::F12,
            KeyCode::ControlLeft,
            KeyCode::ControlRight,
            KeyCode::ShiftLeft,
            KeyCode::ShiftRight,
            KeyCode::AltLeft,
            KeyCode::AltRight,
            KeyCode::MetaLeft,
            KeyCode::Enter,
            KeyCode::NumpadEnter,
            KeyCode::Escape,
            KeyCode::ArrowUp,
            KeyCode::ArrowRight,
            KeyCode::Delete,
            KeyCode::Space,
        ];
        for k in keys {
            let (vk, ext) = keycode_to_vk(k);
            assert_eq!(vk_to_keycode(vk as u32, ext), Some(k), "key={k:?}");
        }
    }
}
