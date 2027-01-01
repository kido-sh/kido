import AppKit
import ApplicationServices
import CoreGraphics
import Foundation
import os

/// Linux `input-event-codes.h` evdev keycodes and pointer button codes mapped to macOS Carbon `kVK_*`.
public enum EvdevKeymap {
    // Standard Linux EV_KEY pointer buttons.
    public static let btnLeft: Int32 = 0x110
    public static let btnRight: Int32 = 0x111
    public static let btnMiddle: Int32 = 0x112
    public static let btnSide: Int32 = 0x113
    public static let btnExtra: Int32 = 0x114

    // Linux evdev keycode -> macOS Carbon CGKeyCode (kVK_*).
    private static let evdevToMacTable: [UInt16: UInt16] = [
        // Row 0: Escape & Function keys
        1: 0x35,    // KEY_ESC -> kVK_Escape
        59: 0x7A,   // KEY_F1 -> kVK_F1
        60: 0x78,   // KEY_F2 -> kVK_F2
        61: 0x63,   // KEY_F3 -> kVK_F3
        62: 0x76,   // KEY_F4 -> kVK_F4
        63: 0x60,   // KEY_F5 -> kVK_F5
        64: 0x61,   // KEY_F6 -> kVK_F6
        65: 0x62,   // KEY_F7 -> kVK_F7
        66: 0x64,   // KEY_F8 -> kVK_F8
        67: 0x65,   // KEY_F9 -> kVK_F9
        68: 0x6D,   // KEY_F10 -> kVK_F10
        87: 0x67,   // KEY_F11 -> kVK_F11
        88: 0x6F,   // KEY_F12 -> kVK_F12
        183: 0x69,  // KEY_F13 -> kVK_F13
        184: 0x6B,  // KEY_F14 -> kVK_F14
        185: 0x71,  // KEY_F15 -> kVK_F15
        186: 0x6A,  // KEY_F16 -> kVK_F16
        187: 0x40,  // KEY_F17 -> kVK_F17
        188: 0x4F,  // KEY_F18 -> kVK_F18
        189: 0x50,  // KEY_F19 -> kVK_F19
        190: 0x5A,  // KEY_F20 -> kVK_F20

        // Row 1: Number row
        41: 0x32,   // KEY_GRAVE -> kVK_ANSI_Grave
        2: 0x12,    // KEY_1 -> kVK_ANSI_1
        3: 0x13,    // KEY_2 -> kVK_ANSI_2
        4: 0x14,    // KEY_3 -> kVK_ANSI_3
        5: 0x15,    // KEY_4 -> kVK_ANSI_4
        6: 0x17,    // KEY_5 -> kVK_ANSI_5
        7: 0x16,    // KEY_6 -> kVK_ANSI_6
        8: 0x1A,    // KEY_7 -> kVK_ANSI_7
        9: 0x1C,    // KEY_8 -> kVK_ANSI_8
        10: 0x19,   // KEY_9 -> kVK_ANSI_9
        11: 0x1D,   // KEY_0 -> kVK_ANSI_0
        12: 0x1B,   // KEY_MINUS -> kVK_ANSI_Minus
        13: 0x18,   // KEY_EQUAL -> kVK_ANSI_Equal
        14: 0x33,   // KEY_BACKSPACE -> kVK_Delete

        // Row 2: QWERTY
        15: 0x30,   // KEY_TAB -> kVK_Tab
        16: 0x0C,   // KEY_Q -> kVK_ANSI_Q
        17: 0x0D,   // KEY_W -> kVK_ANSI_W
        18: 0x0E,   // KEY_E -> kVK_ANSI_E
        19: 0x0F,   // KEY_R -> kVK_ANSI_R
        20: 0x11,   // KEY_T -> kVK_ANSI_T
        21: 0x10,   // KEY_Y -> kVK_ANSI_Y
        22: 0x20,   // KEY_U -> kVK_ANSI_U
        23: 0x22,   // KEY_I -> kVK_ANSI_I
        24: 0x1F,   // KEY_O -> kVK_ANSI_O
        25: 0x23,   // KEY_P -> kVK_ANSI_P
        26: 0x21,   // KEY_LEFTBRACE -> kVK_ANSI_LeftBracket
        27: 0x1E,   // KEY_RIGHTBRACE -> kVK_ANSI_RightBracket
        43: 0x2A,   // KEY_BACKSLASH -> kVK_ANSI_Backslash

        // Row 3: ASDF
        58: 0x39,   // KEY_CAPSLOCK -> kVK_CapsLock
        30: 0x00,   // KEY_A -> kVK_ANSI_A
        31: 0x01,   // KEY_S -> kVK_ANSI_S
        32: 0x02,   // KEY_D -> kVK_ANSI_D
        33: 0x03,   // KEY_F -> kVK_ANSI_F
        34: 0x05,   // KEY_G -> kVK_ANSI_G
        35: 0x04,   // KEY_H -> kVK_ANSI_H
        36: 0x26,   // KEY_J -> kVK_ANSI_J
        37: 0x28,   // KEY_K -> kVK_ANSI_K
        38: 0x25,   // KEY_L -> kVK_ANSI_L
        39: 0x29,   // KEY_SEMICOLON -> kVK_ANSI_Semicolon
        40: 0x27,   // KEY_APOSTROPHE -> kVK_ANSI_Quote
        28: 0x24,   // KEY_ENTER -> kVK_Return

        // Row 4: ZXCV
        42: 0x38,   // KEY_LEFTSHIFT -> kVK_Shift
        86: 0x0A,   // KEY_102ND -> kVK_ISO_Section
        44: 0x06,   // KEY_Z -> kVK_ANSI_Z
        45: 0x07,   // KEY_X -> kVK_ANSI_X
        46: 0x08,   // KEY_C -> kVK_ANSI_C
        47: 0x09,   // KEY_V -> kVK_ANSI_V
        48: 0x0B,   // KEY_B -> kVK_ANSI_B
        49: 0x2D,   // KEY_N -> kVK_ANSI_N
        50: 0x2E,   // KEY_M -> kVK_ANSI_M
        51: 0x2B,   // KEY_COMMA -> kVK_ANSI_Comma
        52: 0x2F,   // KEY_DOT -> kVK_ANSI_Period
        53: 0x2C,   // KEY_SLASH -> kVK_ANSI_Slash
        54: 0x3C,   // KEY_RIGHTSHIFT -> kVK_RightShift

        // Row 5: Modifiers & Space
        29: 0x3B,   // KEY_LEFTCTRL -> kVK_Control
        125: 0x37,  // KEY_LEFTMETA -> kVK_Command
        56: 0x3A,   // KEY_LEFTALT -> kVK_Option
        57: 0x31,   // KEY_SPACE -> kVK_Space
        100: 0x3D,  // KEY_RIGHTALT -> kVK_RightOption
        126: 0x36,  // KEY_RIGHTMETA -> kVK_RightCommand
        127: 0x6E,  // KEY_COMPOSE -> kVK_ContextualMenu
        97: 0x3E,   // KEY_RIGHTCTRL -> kVK_RightControl

        // Navigation & Editing
        110: 0x72,  // KEY_INSERT -> kVK_Help
        102: 0x73,  // KEY_HOME -> kVK_Home
        104: 0x74,  // KEY_PAGEUP -> kVK_PageUp
        111: 0x75,  // KEY_DELETE -> kVK_ForwardDelete
        107: 0x77,  // KEY_END -> kVK_End
        109: 0x79,  // KEY_PAGEDOWN -> kVK_PageDown
        105: 0x7B,  // KEY_LEFT -> kVK_LeftArrow
        106: 0x7C,  // KEY_RIGHT -> kVK_RightArrow
        108: 0x7D,  // KEY_DOWN -> kVK_DownArrow
        103: 0x7E,  // KEY_UP -> kVK_UpArrow

        // Keypad
        69: 0x47,   // KEY_NUMLOCK -> kVK_ANSI_KeypadClear
        98: 0x4B,   // KEY_KPSLASH -> kVK_ANSI_KeypadDivide
        55: 0x43,   // KEY_KPASTERISK -> kVK_ANSI_KeypadMultiply
        74: 0x4E,   // KEY_KPMINUS -> kVK_ANSI_KeypadMinus
        78: 0x45,   // KEY_KPPLUS -> kVK_ANSI_KeypadPlus
        96: 0x4C,   // KEY_KPENTER -> kVK_ANSI_KeypadEnter
        83: 0x41,   // KEY_KPDOT -> kVK_ANSI_KeypadDecimal
        117: 0x51,  // KEY_KPEQUAL -> kVK_ANSI_KeypadEquals
        121: 0x5F,  // KEY_KPCOMMA -> kVK_JIS_KeypadComma
        82: 0x52,   // KEY_KP0 -> kVK_ANSI_Keypad0
        79: 0x53,   // KEY_KP1 -> kVK_ANSI_Keypad1
        80: 0x54,   // KEY_KP2 -> kVK_ANSI_Keypad2
        81: 0x55,   // KEY_KP3 -> kVK_ANSI_Keypad3
        75: 0x56,   // KEY_KP4 -> kVK_ANSI_Keypad4
        76: 0x57,   // KEY_KP5 -> kVK_ANSI_Keypad5
        77: 0x58,   // KEY_KP6 -> kVK_ANSI_Keypad6
        71: 0x59,   // KEY_KP7 -> kVK_ANSI_Keypad7
        72: 0x5B,   // KEY_KP8 -> kVK_ANSI_Keypad8
        73: 0x5C,   // KEY_KP9 -> kVK_ANSI_Keypad9

        // Media & JIS keys
        113: 0x4A,  // KEY_MUTE -> kVK_Mute
        114: 0x49,  // KEY_VOLUMEDOWN -> kVK_VolumeDown
        115: 0x48,  // KEY_VOLUMEUP -> kVK_VolumeUp
        124: 0x5D,  // KEY_YEN -> kVK_JIS_Yen
        89: 0x5E,   // KEY_RO -> kVK_JIS_Underscore
        94: 0x66,   // KEY_MUHENKAN -> kVK_JIS_Eisu
        92: 0x68,   // KEY_HENKAN -> kVK_JIS_Kana
        93: 0x68,   // KEY_KATAKANAHIRAGANA -> kVK_JIS_Kana
    ]

    /// Translates a Linux `input-event-codes.h` evdev keycode into a macOS Carbon `CGKeyCode`.
    public static func linuxEvdevToMacVK(_ evdevKey: UInt16) -> CGKeyCode? {
        evdevToMacTable[evdevKey]
    }

    public static func isModifierKey(evdevKey: UInt16) -> Bool {
        switch evdevKey {
        case 29, 97, 42, 54, 56, 100, 125, 126, 58:
            return true
        default:
            return false
        }
    }

    public static func modifierFlag(forEvdevKey evdevKey: UInt16) -> InputEventFlags {
        switch evdevKey {
        case 42, 54: return .shift
        case 29, 97: return .control
        case 56, 100: return .option
        case 125, 126: return .command
        case 58: return .capsLock
        default: return []
        }
    }

    /// Implicit macOS modifier flags required by AppKit for keypad, arrow, and function keys.
    public static func implicitFlags(forMacVK vk: CGKeyCode) -> CGEventFlags {
        switch vk {
        case 0x41, 0x43, 0x45, 0x47, 0x4B, 0x4C, 0x4E, 0x51,
             0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5B, 0x5C, 0x5F:
            return .maskNumericPad
        case 0x7B, 0x7C, 0x7D, 0x7E:
            return [.maskNumericPad, .maskSecondaryFn]
        case 0x40, 0x4F, 0x50, 0x5A, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65,
             0x67, 0x69, 0x6A, 0x6B, 0x6D, 0x6F, 0x71, 0x72, 0x73, 0x74,
             0x75, 0x76, 0x77, 0x78, 0x79, 0x7A:
            return .maskSecondaryFn
        default:
            return []
        }
    }

    public static func cgEventFlags(from flags: InputEventFlags) -> CGEventFlags {
        var out: CGEventFlags = []
        if flags.contains(.shift) { out.insert(.maskShift) }
        if flags.contains(.control) { out.insert(.maskControl) }
        if flags.contains(.option) { out.insert(.maskAlternate) }
        if flags.contains(.command) { out.insert(.maskCommand) }
        if flags.contains(.capsLock) { out.insert(.maskAlphaShift) }
        if flags.contains(.numericPad) { out.insert(.maskNumericPad) }
        if flags.contains(.function) { out.insert(.maskSecondaryFn) }
        return out
    }

    /// Translates standard Linux Wayland/XKB modifier masks (`mods_depressed` / `mods_locked`)
    /// into `InputEventFlags` (`bit 0 = Shift`, `bit 1 = Lock`, `bit 2 = Ctrl`, `bit 3 = Alt`, `bit 6 = Super`).
    public static func inputFlags(fromXkbDepressed depressed: UInt32, locked: UInt32) -> InputEventFlags {
        var out: InputEventFlags = []
        if (depressed & (1 << 0)) != 0 { out.insert(.shift) }
        // Drive CapsLock solely from XKB locked state (never local toggle XOR).
        if (locked & (1 << 1)) != 0 { out.insert(.capsLock) }
        if (depressed & (1 << 2)) != 0 { out.insert(.control) }
        if (depressed & (1 << 3)) != 0 { out.insert(.option) }
        if (depressed & (1 << 6)) != 0 { out.insert(.command) }
        return out
    }

    /// Maps Linux `BTN_LEFT/RIGHT/MIDDLE/SIDE/EXTRA` (or 1-based 1/2/3 button indices) to `CGMouseButton`.
    public static func mouseButton(from code: Int32) -> CGMouseButton? {
        switch code {
        case btnLeft, 1:
            return .left
        case btnRight, 2:
            return .right
        case btnMiddle, 3:
            return .center
        case btnSide, 4:
            return CGMouseButton(rawValue: 3)
        case btnExtra, 5:
            return CGMouseButton(rawValue: 4)
        default:
            return nil
        }
    }

    /// Negates a signed 32-bit scroll delta without trapping on `Int32.min`.
    public static func negateScrollDelta(_ value: Int32) -> Int32 {
        value == Int32.min ? Int32.max : -value
    }
}

/// Pure, testable translation of incoming `InputEventMessage` records into macOS actions.
public enum TranslatedInputAction: Equatable, Sendable {
    case mouseMove(point: CGPoint, dragButton: CGMouseButton?, flags: CGEventFlags)
    case mouseButton(point: CGPoint, button: CGMouseButton, isDown: Bool, clickCount: Int64, flags: CGEventFlags)
    case scroll(point: CGPoint, deltaX: Int32, deltaY: Int32, flags: CGEventFlags)
    case key(macVK: CGKeyCode, isDown: Bool, isModifier: Bool, flags: CGEventFlags)
    case focus(activate: Bool)
    case close
    case resize(size: CGSize)
    case raise
}

/// Result of releasing held inputs across a session teardown or window prune.
/// Modifier releases are returned separately from window-bound button releases so they always
/// post globally via the HID event tap even when zero target windows remain.
public struct InputReleaseBatch: Equatable, Sendable {
    public var buttonReleases: [(wid: UInt32, action: TranslatedInputAction)]
    public var modifierReleases: [TranslatedInputAction]

    public init(
        buttonReleases: [(wid: UInt32, action: TranslatedInputAction)] = [],
        modifierReleases: [TranslatedInputAction] = []
    ) {
        self.buttonReleases = buttonReleases
        self.modifierReleases = modifierReleases
    }

    public static func == (lhs: InputReleaseBatch, rhs: InputReleaseBatch) -> Bool {
        guard lhs.modifierReleases == rhs.modifierReleases,
              lhs.buttonReleases.count == rhs.buttonReleases.count else { return false }
        for (a, b) in zip(lhs.buttonReleases, rhs.buttonReleases) {
            if a.wid != b.wid || a.action != b.action { return false }
        }
        return true
    }
}

/// Pure stateful translator tracking cursor positions, held mouse buttons, double-click timing,
/// and independent left/right modifier keys per target window.
public struct InputEventTranslator: Sendable {
    private static let doubleClickWindowMs: UInt64 = 400
    private static let doubleClickRadius: CGFloat = 5.0

    private struct WindowInputState: Sendable {
        var lastPoint: CGPoint
        var heldButtons: Set<UInt32> = []
        var lastClickTimeMs: UInt64 = 0
        var lastClickPoint: CGPoint = .zero
        var lastClickButton: UInt32 = 0
        var clickCount: Int64 = 0
    }

    private var windows: [UInt32: WindowInputState] = [:]
    /// Independently tracked held evdev modifier keys (`42/54`, `29/97`, `56/100`, `125/126`).
    private var heldModifierKeys: Set<UInt16> = []
    /// Tracks which window last pressed each held modifier key so pruning releases modifiers
    /// even when no explicit `FOCUS` event preceded `.key`.
    private var modifierOwnerByKey: [UInt16: UInt32] = [:]
    private var capsLockLocked: Bool = false

    public init() {}

    public var activeHeldModifiers: Set<UInt16> { heldModifierKeys }

    /// Releases any held mouse buttons on `wid` and any held modifiers owned by `wid` (or all
    /// held modifiers when `releaseModifiers` is true) BEFORE removing `wid` from tracked windows.
    public mutating func removeWindow(_ wid: UInt32, releaseModifiers: Bool = false) -> InputReleaseBatch {
        var buttonReleases: [(UInt32, TranslatedInputAction)] = []
        if let state = windows.removeValue(forKey: wid) {
            for rawBtn in state.heldButtons.sorted() {
                if let button = CGMouseButton(rawValue: rawBtn) {
                    buttonReleases.append((wid, .mouseButton(
                        point: state.lastPoint,
                        button: button,
                        isDown: false,
                        clickCount: 1,
                        flags: []
                    )))
                }
            }
        }
        let modReleases: [TranslatedInputAction]
        if releaseModifiers {
            modReleases = releaseAllModifiers()
        } else {
            let ownedKeys = modifierOwnerByKey
                .filter { $0.value == wid }
                .map { $0.key }
                .sorted()
            modReleases = releaseModifierKeys(ownedKeys)
        }
        return InputReleaseBatch(buttonReleases: buttonReleases, modifierReleases: modReleases)
    }

    /// Synthesizes release events for any held buttons on `wid` and all held modifiers,
    /// then clears their state (used on focus loss to prevent stuck keys/buttons).
    public mutating func releaseAllForWindow(_ wid: UInt32) -> [TranslatedInputAction] {
        var releases: [TranslatedInputAction] = []
        if var state = windows[wid] {
            for rawBtn in state.heldButtons.sorted() {
                if let button = CGMouseButton(rawValue: rawBtn) {
                    releases.append(.mouseButton(
                        point: state.lastPoint,
                        button: button,
                        isDown: false,
                        clickCount: 1,
                        flags: []
                    ))
                }
            }
            state.heldButtons.removeAll()
            windows[wid] = state
        }
        releases.append(contentsOf: releaseAllModifiers())
        return releases
    }

    /// Synthesizes releases across every tracked window and all held modifiers (on session teardown).
    /// Modifier releases are emitted globally even when `windows` is already empty.
    public mutating func releaseAll() -> InputReleaseBatch {
        var buttonReleases: [(UInt32, TranslatedInputAction)] = []
        for wid in windows.keys.sorted() {
            guard var state = windows[wid] else { continue }
            for rawBtn in state.heldButtons.sorted() {
                if let button = CGMouseButton(rawValue: rawBtn) {
                    buttonReleases.append((wid, .mouseButton(
                        point: state.lastPoint,
                        button: button,
                        isDown: false,
                        clickCount: 1,
                        flags: []
                    )))
                }
            }
            state.heldButtons.removeAll()
            windows[wid] = state
        }
        windows.removeAll()
        let modReleases = releaseAllModifiers()
        return InputReleaseBatch(buttonReleases: buttonReleases, modifierReleases: modReleases)
    }

    /// Handles a modifier key-up event even when its target window has already been pruned,
    /// ensuring synthetic host teardown key-ups never leave global modifiers stuck.
    public mutating func translateOrphanModifierRelease(_ event: InputEventMessage) -> TranslatedInputAction? {
        guard event.kind == .key,
              event.b == 0,
              event.a >= 0, event.a <= Int32(UInt16.max) else {
            return nil
        }
        let evdev = UInt16(event.a)
        guard EvdevKeymap.isModifierKey(evdevKey: evdev),
              evdev != 58,
              let macVK = EvdevKeymap.linuxEvdevToMacVK(evdev) else {
            return nil
        }
        let xkbMods = EvdevKeymap.inputFlags(
            fromXkbDepressed: UInt32(bitPattern: event.c),
            locked: UInt32(bitPattern: event.d)
        )
        capsLockLocked = xkbMods.contains(.capsLock) || event.flags.contains(.capsLock)
        guard heldModifierKeys.remove(evdev) != nil else {
            modifierOwnerByKey.removeValue(forKey: evdev)
            return nil
        }
        modifierOwnerByKey.removeValue(forKey: evdev)
        let remainingFlags = EvdevKeymap.cgEventFlags(from: currentTrackedModifierFlags())
        return .key(macVK: macVK, isDown: false, isModifier: true, flags: remainingFlags)
    }

    private mutating func releaseAllModifiers() -> [TranslatedInputAction] {
        let held = heldModifierKeys.sorted()
        let releases = releaseModifierKeys(held)
        capsLockLocked = false
        return releases
    }

    private mutating func releaseModifierKeys(_ keys: [UInt16]) -> [TranslatedInputAction] {
        var releases: [TranslatedInputAction] = []
        for evdev in keys {
            guard heldModifierKeys.remove(evdev) != nil else {
                modifierOwnerByKey.removeValue(forKey: evdev)
                continue
            }
            modifierOwnerByKey.removeValue(forKey: evdev)
            if let macVK = EvdevKeymap.linuxEvdevToMacVK(evdev) {
                let remainingFlags = EvdevKeymap.cgEventFlags(from: currentTrackedModifierFlags())
                releases.append(.key(macVK: macVK, isDown: false, isModifier: true, flags: remainingFlags))
            }
        }
        return releases
    }

    private func currentTrackedModifierFlags() -> InputEventFlags {
        var out: InputEventFlags = []
        for evdev in heldModifierKeys {
            out.formUnion(EvdevKeymap.modifierFlag(forEvdevKey: evdev))
        }
        if capsLockLocked {
            out.insert(.capsLock)
        }
        return out
    }

    /// Resolves window-local coordinates encoded in `(rawX, rawY, flags)` into global screen points.
    public static func resolvePoint(
        rawX: Int32,
        rawY: Int32,
        flags: InputEventFlags,
        windowFrame: CGRect
    ) -> CGPoint {
        guard !windowFrame.isNull, !windowFrame.isInfinite,
              windowFrame.origin.x.isFinite, windowFrame.origin.y.isFinite,
              windowFrame.width.isFinite, windowFrame.height.isFinite else {
            return .zero
        }
        let localX: CGFloat
        let localY: CGFloat
        if flags.contains(.normalizedCoords) {
            let nx = min(max(Double(rawX) / 65535.0, 0.0), 1.0)
            let ny = min(max(Double(rawY) / 65535.0, 0.0), 1.0)
            localX = CGFloat(nx) * windowFrame.width
            localY = CGFloat(ny) * windowFrame.height
        } else if flags.contains(.fixed24_8Coords) {
            localX = CGFloat(Double(rawX) / 256.0)
            localY = CGFloat(Double(rawY) / 256.0)
        } else {
            localX = CGFloat(rawX)
            localY = CGFloat(rawY)
        }
        return CGPoint(x: windowFrame.minX + localX, y: windowFrame.minY + localY)
    }

    /// Convenience wrapper returning the primary translated action (used by single-event callers).
    public mutating func translate(_ event: InputEventMessage, windowFrame: CGRect) -> TranslatedInputAction? {
        translateBatch(event, windowFrame: windowFrame).last
    }

    /// Translates `event` into one or more macOS actions (e.g. `FOCUS(0)` emits synthetic button/modifier
    /// releases before the unfocus action).
    public mutating func translateBatch(_ event: InputEventMessage, windowFrame: CGRect) -> [TranslatedInputAction] {
        var state = windows[event.wid] ?? WindowInputState(
            lastPoint: CGPoint(x: windowFrame.midX, y: windowFrame.midY)
        )
        defer { windows[event.wid] = state }

        let combinedFlags = currentTrackedModifierFlags().union(event.flags)
        let cgFlags = EvdevKeymap.cgEventFlags(from: combinedFlags)

        switch event.kind {
        case .pointerMove:
            let point = Self.resolvePoint(rawX: event.a, rawY: event.b, flags: event.flags, windowFrame: windowFrame)
            state.lastPoint = point
            let dragBtn: CGMouseButton?
            if state.heldButtons.contains(CGMouseButton.left.rawValue) {
                dragBtn = .left
            } else if state.heldButtons.contains(CGMouseButton.right.rawValue) {
                dragBtn = .right
            } else if let other = state.heldButtons.first {
                dragBtn = CGMouseButton(rawValue: other)
            } else {
                dragBtn = nil
            }
            return [.mouseMove(point: point, dragButton: dragBtn, flags: cgFlags)]

        case .pointerButton:
            // Canonical shared host layout: a = x, b = y, c = button, d = pressed (1/0).
            // Always resolve (a, b) explicitly so clicks at surface origin (0, 0) are exact.
            guard let button = EvdevKeymap.mouseButton(from: event.c) else { return [] }
            let isDown = event.d != 0
            let point = Self.resolvePoint(rawX: event.a, rawY: event.b, flags: event.flags, windowFrame: windowFrame)
            state.lastPoint = point

            if isDown {
                state.heldButtons.insert(button.rawValue)
                let withinTime = event.tsMs > 0
                    && state.lastClickTimeMs > 0
                    && event.tsMs >= state.lastClickTimeMs
                    && (event.tsMs - state.lastClickTimeMs) <= Self.doubleClickWindowMs
                let withinDist = hypot(point.x - state.lastClickPoint.x, point.y - state.lastClickPoint.y) <= Self.doubleClickRadius
                if withinTime && withinDist && state.lastClickButton == button.rawValue {
                    state.clickCount = min(state.clickCount + 1, 3)
                } else {
                    state.clickCount = 1
                }
                state.lastClickTimeMs = event.tsMs
                state.lastClickPoint = point
                state.lastClickButton = button.rawValue
            } else {
                state.heldButtons.remove(button.rawValue)
            }
            return [.mouseButton(
                point: point,
                button: button,
                isDown: isDown,
                clickCount: max(1, state.clickCount),
                flags: cgFlags
            )]

        case .scroll:
            // Canonical shared host layout: a = x, b = y, c = dx (+right), d = dy (+down).
            // Always resolve (a, b) explicitly, and negate dx/dy for CGEvent (+left, +up).
            let point = Self.resolvePoint(rawX: event.a, rawY: event.b, flags: event.flags, windowFrame: windowFrame)
            state.lastPoint = point
            let cgDeltaX = EvdevKeymap.negateScrollDelta(event.c)
            let cgDeltaY = EvdevKeymap.negateScrollDelta(event.d)
            return [.scroll(point: point, deltaX: cgDeltaX, deltaY: cgDeltaY, flags: cgFlags)]

        case .key:
            // Canonical shared host layout: a = evdev keycode, b = pressed (1/0), c = mods_depressed, d = mods_locked.
            guard event.a >= 0, event.a <= Int32(UInt16.max),
                  let macVK = EvdevKeymap.linuxEvdevToMacVK(UInt16(event.a)) else {
                return []
            }
            let evdev = UInt16(event.a)
            let isDown = event.b != 0
            let isModifier = EvdevKeymap.isModifierKey(evdevKey: evdev)
            let xkbMods = EvdevKeymap.inputFlags(
                fromXkbDepressed: UInt32(bitPattern: event.c),
                locked: UInt32(bitPattern: event.d)
            )
            // Drive CapsLock solely from XKB locked state or explicit flag.
            capsLockLocked = xkbMods.contains(.capsLock) || event.flags.contains(.capsLock)

            if isModifier && evdev != 58 {
                if isDown {
                    heldModifierKeys.insert(evdev)
                    modifierOwnerByKey[evdev] = event.wid
                } else {
                    heldModifierKeys.remove(evdev)
                    modifierOwnerByKey.removeValue(forKey: evdev)
                }
            }

            var finalModFlags = currentTrackedModifierFlags().union(event.flags).union(xkbMods)
            if isModifier && evdev != 58 {
                let bit = EvdevKeymap.modifierFlag(forEvdevKey: evdev)
                if isDown {
                    finalModFlags.insert(bit)
                } else if !currentTrackedModifierFlags().contains(bit) {
                    // On Wayland, wl_keyboard.key(released) precedes wl_keyboard.modifiers,
                    // so event.c still carries the released modifier bit; clear it explicitly
                    // when neither left nor right sibling remains held.
                    finalModFlags.remove(bit)
                }
            }

            var finalCGFlags = EvdevKeymap.cgEventFlags(from: finalModFlags)
            finalCGFlags.formUnion(EvdevKeymap.implicitFlags(forMacVK: macVK))
            return [.key(macVK: macVK, isDown: isDown, isModifier: isModifier, flags: finalCGFlags)]

        case .focus:
            let activate = event.a != 0
            if !activate {
                windows[event.wid] = state
                var actions = releaseAllForWindow(event.wid)
                // Re-read state so defer does not overwrite cleared heldButtons.
                state = windows[event.wid] ?? state
                actions.append(.focus(activate: false))
                return actions
            }
            return [.focus(activate: true)]

        case .close:
            return [.close]

        case .resize:
            let minDim = VmmWindowEnumeration.minimumWindowDimensionPt
            let w = max(CGFloat(event.a), minDim)
            let h = max(CGFloat(event.b), minDim)
            return [.resize(size: CGSize(width: w, height: h))]

        case .raise:
            return [.raise]
        }
    }
}

/// Live macOS input injector with off-transport serial dispatch, main-thread AppKit isolation,
/// native IME activation on `FOCUS`, AX messaging timeouts, and stuck-modifier/button cleanup.
public final class SeamlessInputInjector: @unchecked Sendable {
    public struct TargetWindow: Sendable {
        public var wid: CGWindowID
        public var pid: pid_t
        public var frame: CGRect

        public init(wid: CGWindowID, pid: pid_t, frame: CGRect) {
            self.wid = wid
            self.pid = pid
            self.frame = frame
        }
    }

    private struct State {
        var targets: [UInt32: TargetWindow] = [:]
        var translator = InputEventTranslator()
        var lastRaiseByWID: [UInt32: UInt64] = [:]
        var frontmostPID: pid_t = 0
        var focusedWID: UInt32?
        var maxWindowSizePt: CGSize?
    }

    private let lock = OSAllocatedUnfairLock(initialState: State())
    private let inputQueue = DispatchQueue(label: "sh.kido.seamless.input", qos: .userInteractive)
    private static let minimumRaiseIntervalMs: UInt64 = 200

    /// Invoked on `inputQueue` after a `.resize` or `.close` AX action settles (~35 ms) so
    /// the daemon can re-sync window geometry and snap back fixed-size windows on rejected resizes.
    public var onWindowGeometryActionCompleted: (@Sendable (_ wid: UInt32, _ wasResize: Bool, _ requestedSize: CGSize?) -> Void)?

    public init() {}

    public static var hasAccessibilityPermission: Bool {
        AXIsProcessTrusted()
    }

    public func updateFrontmostPID(_ pid: pid_t) {
        lock.withLock { $0.frontmostPID = pid }
    }

    /// Configures an upper bound on interactive resize dimensions (e.g. usable virtual canvas size).
    public func updateMaxWindowSize(_ size: CGSize?) {
        lock.withLock { $0.maxWindowSizePt = size }
    }

    /// Clamps a requested resize size to the shared `[80, maxWindowSizePt]` window bounds.
    public static func clampedResizeTarget(_ size: CGSize, maxSize: CGSize?) -> CGSize {
        let minDim = VmmWindowEnumeration.minimumWindowDimensionPt
        var w = max(size.width.isFinite ? size.width.rounded() : minDim, minDim)
        var h = max(size.height.isFinite ? size.height.rounded() : minDim, minDim)
        if let maxSize, maxSize.width.isFinite, maxSize.height.isFinite {
            if maxSize.width >= minDim {
                w = min(w, maxSize.width.rounded(.down))
            }
            if maxSize.height >= minDim {
                h = min(h, maxSize.height.rounded(.down))
            }
        }
        return CGSize(width: w, height: h)
    }

    /// Serializes target updates and pruning on `inputQueue`, synthesizing held button and
    /// modifier releases BEFORE removing closed windows so no keys or buttons stick.
    public func syncWindows(_ list: [TargetWindow]) {
        inputQueue.async { [weak self] in
            guard let self else { return }
            let releaseWork: (
                buttons: [(TargetWindow, TranslatedInputAction)],
                modifiers: [TranslatedInputAction],
                frontPID: pid_t
            ) = self.lock.withLock { state in
                var updated: [UInt32: TargetWindow] = [:]
                updated.reserveCapacity(list.count)
                for item in list {
                    updated[UInt32(item.wid)] = item
                }
                var buttons: [(TargetWindow, TranslatedInputAction)] = []
                var modifiers: [TranslatedInputAction] = []
                for (oldID, oldTarget) in state.targets where updated[oldID] == nil {
                    let wasFocused = (state.focusedWID == oldID)
                    if wasFocused {
                        state.focusedWID = nil
                    }
                    let batch = state.translator.removeWindow(oldID, releaseModifiers: wasFocused)
                    for item in batch.buttonReleases {
                        buttons.append((oldTarget, item.action))
                    }
                    modifiers.append(contentsOf: batch.modifierReleases)
                    state.lastRaiseByWID.removeValue(forKey: oldID)
                }
                if updated.isEmpty && !state.translator.activeHeldModifiers.isEmpty {
                    let extra = state.translator.releaseAll()
                    modifiers.append(contentsOf: extra.modifierReleases)
                }
                state.targets = updated
                return (buttons, modifiers, state.frontmostPID)
            }
            for (target, action) in releaseWork.buttons {
                self.execute(action: action, target: target, frontmostPID: releaseWork.frontPID)
            }
            for modAction in releaseWork.modifiers {
                self.postGlobalModifierRelease(modAction)
            }
        }
    }

    /// Synthesizes release events for all held buttons and global modifier keys on session teardown.
    public func resetSession() {
        inputQueue.async { [weak self] in
            guard let self else { return }
            let work: (
                buttons: [(TargetWindow, TranslatedInputAction)],
                modifiers: [TranslatedInputAction],
                frontPID: pid_t
            ) = self.lock.withLock { state in
                let frontPID = state.frontmostPID
                let targets = state.targets
                let batch = state.translator.releaseAll()
                state.focusedWID = nil
                state.lastRaiseByWID.removeAll()
                let buttons: [(TargetWindow, TranslatedInputAction)] = batch.buttonReleases.compactMap { item in
                    guard let target = targets[item.wid] else { return nil }
                    return (target, item.action)
                }
                return (buttons, batch.modifierReleases, frontPID)
            }
            for (target, action) in work.buttons {
                self.execute(action: action, target: target, frontmostPID: work.frontPID)
            }
            for modAction in work.modifiers {
                self.postGlobalModifierRelease(modAction)
            }
        }
    }

    /// Enqueues an incoming `INPUT_EVENT` onto the dedicated input serial queue so AX IPC never
    /// stalls the transport reader thread.
    public func inject(_ event: InputEventMessage) {
        inputQueue.async { [weak self] in
            guard let self else { return }
            let dispatch: (
                target: TargetWindow?,
                actions: [TranslatedInputAction],
                frontPID: pid_t,
                orphanModRelease: TranslatedInputAction?
            ) = self.lock.withLock { state in
                guard let target = state.targets[event.wid] else {
                    let orphan = state.translator.translateOrphanModifierRelease(event)
                    return (nil, [], state.frontmostPID, orphan)
                }
                let actions = state.translator.translateBatch(event, windowFrame: target.frame)
                if case .focus(let activate) = actions.last {
                    state.focusedWID = activate ? event.wid : (state.focusedWID == event.wid ? nil : state.focusedWID)
                }
                return (target, actions, state.frontmostPID, nil)
            }
            if let orphan = dispatch.orphanModRelease {
                self.postGlobalModifierRelease(orphan)
                return
            }
            guard let target = dispatch.target, !dispatch.actions.isEmpty else { return }
            for action in dispatch.actions {
                self.execute(action: action, target: target, frontmostPID: dispatch.frontPID)
            }
        }
    }

    private func execute(action: TranslatedInputAction, target: TargetWindow, frontmostPID: pid_t) {
        switch action {
        case .mouseMove(let point, let dragButton, let flags):
            let type: CGEventType
            let button: CGMouseButton
            switch dragButton {
            case .left:
                type = .leftMouseDragged
                button = .left
            case .right:
                type = .rightMouseDragged
                button = .right
            case .some(let other):
                type = .otherMouseDragged
                button = other
            case .none:
                type = .mouseMoved
                button = .left
            }
            guard let cgEvent = CGEvent(
                mouseEventSource: nil,
                mouseType: type,
                mouseCursorPosition: point,
                mouseButton: button
            ) else { return }
            cgEvent.flags = flags
            cgEvent.post(tap: .cghidEventTap)

        case .mouseButton(let point, let button, let isDown, let clickCount, let flags):
            if isDown {
                ensureWindowRaised(target: target, force: true)
            }
            let type: CGEventType
            switch (button, isDown) {
            case (.left, true): type = .leftMouseDown
            case (.left, false): type = .leftMouseUp
            case (.right, true): type = .rightMouseDown
            case (.right, false): type = .rightMouseUp
            case (_, true): type = .otherMouseDown
            case (_, false): type = .otherMouseUp
            }
            guard let cgEvent = CGEvent(
                mouseEventSource: nil,
                mouseType: type,
                mouseCursorPosition: point,
                mouseButton: button
            ) else { return }
            cgEvent.flags = flags
            if button != .left && button != .right {
                cgEvent.setIntegerValueField(.mouseEventButtonNumber, value: Int64(button.rawValue))
            }
            if clickCount > 1 {
                cgEvent.setIntegerValueField(.mouseEventClickState, value: clickCount)
            }
            cgEvent.post(tap: .cghidEventTap)

        case .scroll(let point, let dx, let dy, let flags):
            guard let scroll = CGEvent(
                scrollWheelEvent2Source: nil,
                units: .pixel,
                wheelCount: 2,
                wheel1: dy,
                wheel2: dx,
                wheel3: 0
            ) else { return }
            scroll.location = point
            scroll.flags = flags
            scroll.post(tap: .cghidEventTap)

        case .key(let macVK, let isDown, let isModifier, let flags):
            if isModifier && !isDown {
                // Always post modifier releases through the HID tap so global modifier state
                // clears cleanly even if focus changed or the target window closed.
                postGlobalModifierRelease(action)
                return
            }
            guard let keyEvent = CGEvent(
                keyboardEventSource: nil,
                virtualKey: macVK,
                keyDown: isDown
            ) else { return }
            keyEvent.flags = flags
            if isModifier {
                keyEvent.type = .flagsChanged
            }
            // Posting through `.cghidEventTap` when the target app is confirmed frontmost ensures
            // native macOS IMK / Pinyin / Japanese / dead-key composition works seamlessly.
            if frontmostPID == target.pid {
                keyEvent.post(tap: .cghidEventTap)
            } else {
                keyEvent.postToPid(target.pid)
            }

        case .focus(let activate):
            if activate {
                activateAndRaise(pid: target.pid, wid: target.wid)
            }

        case .close:
            closeWindow(pid: target.pid, wid: target.wid)
            let wid = UInt32(target.wid)
            inputQueue.asyncAfter(deadline: .now() + .milliseconds(35)) { [weak self] in
                self?.onWindowGeometryActionCompleted?(wid, false, nil)
            }

        case .resize(let size):
            let maxSize = lock.withLock { $0.maxWindowSizePt }
            let clamped = Self.clampedResizeTarget(size, maxSize: maxSize)
            _ = resizeWindow(pid: target.pid, wid: target.wid, to: clamped)
            let wid = UInt32(target.wid)
            inputQueue.asyncAfter(deadline: .now() + .milliseconds(35)) { [weak self] in
                self?.onWindowGeometryActionCompleted?(wid, true, clamped)
            }

        case .raise:
            activateAndRaise(pid: target.pid, wid: target.wid)
        }
    }

    private func ensureWindowRaised(target: TargetWindow, force: Bool) {
        let nowMs = MonotonicClock.nowMs()
        let shouldRaise = lock.withLock { state -> Bool in
            let last = state.lastRaiseByWID[UInt32(target.wid)] ?? 0
            if !force && nowMs >= last && (nowMs - last) < Self.minimumRaiseIntervalMs {
                return false
            }
            if !force && state.frontmostPID == target.pid {
                return false
            }
            state.lastRaiseByWID[UInt32(target.wid)] = nowMs
            return true
        }
        if shouldRaise {
            activateAndRaise(pid: target.pid, wid: target.wid)
        }
    }

    private func postGlobalModifierRelease(_ action: TranslatedInputAction) {
        guard case .key(let macVK, let isDown, true, let flags) = action else { return }
        guard let keyEvent = CGEvent(
            keyboardEventSource: nil,
            virtualKey: macVK,
            keyDown: isDown
        ) else { return }
        keyEvent.type = .flagsChanged
        keyEvent.flags = flags
        keyEvent.post(tap: .cghidEventTap)
    }

    private func activateAndRaise(pid: pid_t, wid: CGWindowID) {
        if let axWin = AsyncTitlebarEnumerator.findAXWindow(pid: pid, wid: wid) {
            _ = AXUIElementSetAttributeValue(axWin, kAXMinimizedAttribute as CFString, kCFBooleanFalse)
            _ = AXUIElementSetAttributeValue(axWin, kAXMainAttribute as CFString, kCFBooleanTrue)
            _ = AXUIElementPerformAction(axWin, kAXRaiseAction as CFString)
        }
        // Do NOT optimistically update frontmostPID before async activation completes;
        // NSWorkspace.didActivateApplicationNotification updates frontmostPID once confirmed.
        DispatchQueue.main.async {
            NSRunningApplication(processIdentifier: pid)?.activate()
        }
    }

    private func closeWindow(pid: pid_t, wid: CGWindowID) {
        guard let axWin = AsyncTitlebarEnumerator.findAXWindow(pid: pid, wid: wid) else { return }
        var closeBtnVal: CFTypeRef?
        guard AXUIElementCopyAttributeValue(axWin, kAXCloseButtonAttribute as CFString, &closeBtnVal) == .success,
              let closeBtnVal,
              CFGetTypeID(closeBtnVal) == AXUIElementGetTypeID() else { return }
        let closeBtn = unsafeBitCast(closeBtnVal, to: AXUIElement.self)
        _ = AXUIElementSetMessagingTimeout(closeBtn, 0.25)
        _ = AXUIElementPerformAction(closeBtn, kAXPressAction as CFString)
    }

    @discardableResult
    private func resizeWindow(pid: pid_t, wid: CGWindowID, to size: CGSize) -> Bool {
        guard let axWin = AsyncTitlebarEnumerator.findAXWindow(pid: pid, wid: wid) else { return false }
        var settable = DarwinBoolean(false)
        if AXUIElementIsAttributeSettable(axWin, kAXSizeAttribute as CFString, &settable) == .success,
           !settable.boolValue {
            return false
        }
        var target = size
        guard let axSize = AXValueCreate(.cgSize, &target) else { return false }
        return AXUIElementSetAttributeValue(axWin, kAXSizeAttribute as CFString, axSize) == .success
    }
}
