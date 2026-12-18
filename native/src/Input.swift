import Foundation
import AppKit
import CoreGraphics

let keyMap: [String: CGKeyCode] = [
    "a": 0, "s": 1, "d": 2, "f": 3, "h": 4, "g": 5, "z": 6, "x": 7, "c": 8, "v": 9,
    "b": 11, "q": 12, "w": 13, "e": 14, "r": 15, "y": 16, "t": 17, "1": 18, "2": 19,
    "3": 20, "4": 21, "6": 22, "5": 23, "9": 25, "7": 26, "8": 28, "0": 29, "o": 31,
    "u": 32, "i": 34, "p": 35, "enter": 36, "return": 36, "l": 37, "j": 38, "k": 40,
    "n": 45, "m": 46, "tab": 48, "space": 49, "backspace": 51, "delete": 51, "esc": 53,
    "escape": 53, "f1": 122, "f2": 120, "f3": 99, "f4": 118, "f5": 96, "f6": 97,
    "f7": 98, "f8": 100, "f9": 101, "f10": 109, "f11": 103, "f12": 111,
    "home": 115, "pageup": 116, "forwarddelete": 117, "end": 119, "pagedown": 121,
    "left": 123, "right": 124, "down": 125, "up": 126
]

func parseModifiers(_ list: [String]) -> CGEventFlags {
    var flags: CGEventFlags = []
    for p in list {
        switch p.lowercased() {
        case "cmd", "command", "meta": flags.insert(.maskCommand)
        case "ctrl", "control": flags.insert(.maskControl)
        case "alt", "opt", "option": flags.insert(.maskAlternate)
        case "shift": flags.insert(.maskShift)
        default: break
        }
    }
    return flags
}

func performClick(x: Double, y: Double, button: String, clicks: Int, modifiers: [String], restoreCursor: Bool = true) {
    let origLoc = restoreCursor ? CGEvent(source: nil)?.location : nil
    let pt = CGPoint(x: x, y: y)
    let b = button.lowercased()
    let btn: CGMouseButton = b == "right" ? .right : (b == "center" || b == "middle" ? .center : .left)
    let downType: CGEventType = btn == .right ? .rightMouseDown : (btn == .center ? .otherMouseDown : .leftMouseDown)
    let upType: CGEventType = btn == .right ? .rightMouseUp : (btn == .center ? .otherMouseUp : .leftMouseUp)
    let flags = parseModifiers(modifiers)

    if let move = CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: pt, mouseButton: btn) {
        move.post(tap: .cghidEventTap)
    }
    usleep(15_000)

    for c in 1...max(1, clicks) {
        if let down = CGEvent(mouseEventSource: nil, mouseType: downType, mouseCursorPosition: pt, mouseButton: btn),
           let up = CGEvent(mouseEventSource: nil, mouseType: upType, mouseCursorPosition: pt, mouseButton: btn) {
            down.flags = flags; up.flags = flags
            down.setIntegerValueField(.mouseEventClickState, value: Int64(c))
            up.setIntegerValueField(.mouseEventClickState, value: Int64(c))
            down.post(tap: .cghidEventTap)
            usleep(20_000)
            up.post(tap: .cghidEventTap)
            if c < clicks { usleep(35_000) }
        }
    }
    if let orig = origLoc {
        usleep(10_000)
        CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: orig, mouseButton: .left)?.post(tap: .cghidEventTap)
    }
}

func performDrag(x1: Double, y1: Double, x2: Double, y2: Double, steps: Int, durationMs: Int) {
    let n = max(2, steps)
    let sleepUs = UInt32(max(5, durationMs / n) * 1000)
    let pStart = CGPoint(x: x1, y: y1)
    let pEnd = CGPoint(x: x2, y: y2)

    CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: pStart, mouseButton: .left)?.post(tap: .cghidEventTap)
    usleep(20_000)
    CGEvent(mouseEventSource: nil, mouseType: .leftMouseDown, mouseCursorPosition: pStart, mouseButton: .left)?.post(tap: .cghidEventTap)
    usleep(30_000)
    for i in 1...n {
        let t = Double(i) / Double(n)
        let cur = CGPoint(x: x1 + (x2 - x1) * t, y: y1 + (y2 - y1) * t)
        CGEvent(mouseEventSource: nil, mouseType: .leftMouseDragged, mouseCursorPosition: cur, mouseButton: .left)?.post(tap: .cghidEventTap)
        usleep(sleepUs)
    }
    CGEvent(mouseEventSource: nil, mouseType: .leftMouseUp, mouseCursorPosition: pEnd, mouseButton: .left)?.post(tap: .cghidEventTap)
}

func performScroll(x: Double?, y: Double?, dy: Int32, dx: Int32, unit: String = "pixel") {
    if let px = x, let py = y {
        CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: CGPoint(x: px, y: py), mouseButton: .left)?.post(tap: .cghidEventTap)
        usleep(15_000)
    }
    let u: CGScrollEventUnit = unit.lowercased() == "line" ? .line : .pixel
    if let ev = CGEvent(scrollWheelEvent2Source: nil, units: u, wheelCount: 2, wheel1: dy, wheel2: dx, wheel3: 0) {
        ev.post(tap: .cghidEventTap)
    }
}

func sendKeyCode(_ code: CGKeyCode, flags: CGEventFlags = []) {
    if let down = CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: true),
       let up = CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: false) {
        down.flags = flags; up.flags = flags
        down.post(tap: .cghidEventTap)
        usleep(18_000)
        up.post(tap: .cghidEventTap)
    }
}

/// Snapshot & restore ALL NSPasteboard item types (images, RTF, HTML, files, text) cleanly.
func snapshotPasteboard(_ pb: NSPasteboard) -> [[(NSPasteboard.PasteboardType, Data)]] {
    var saved: [[(NSPasteboard.PasteboardType, Data)]] = []
    for item in pb.pasteboardItems ?? [] {
        var pairs: [(NSPasteboard.PasteboardType, Data)] = []
        for t in item.types {
            if let data = item.data(forType: t) {
                pairs.append((t, data))
            }
        }
        if !pairs.isEmpty { saved.append(pairs) }
    }
    return saved
}

func restorePasteboard(_ pb: NSPasteboard, saved: [[(NSPasteboard.PasteboardType, Data)]]) {
    pb.clearContents()
    guard !saved.isEmpty else { return }
    var items: [NSPasteboardItem] = []
    for pairs in saved {
        let item = NSPasteboardItem()
        for (t, d) in pairs {
            item.setData(d, forType: t)
        }
        items.append(item)
    }
    pb.writeObjects(items)
}

func performTypeText(_ text: String, pressEnter: Bool, forcePaste: Bool) {
    let isShortSingleLine = !forcePaste && !text.contains("\n") && text.count <= 48
    if isShortSingleLine {
        // Direct Unicode CGEvent typing works for both ASCII and CJK without touching pasteboard
        for scalar in text.utf16 {
            var ch = scalar
            if let down = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: true),
               let up = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false) {
                down.keyboardSetUnicodeString(stringLength: 1, unicodeString: &ch)
                up.keyboardSetUnicodeString(stringLength: 1, unicodeString: &ch)
                down.post(tap: .cghidEventTap)
                up.post(tap: .cghidEventTap)
                usleep(6_000)
            }
        }
        if pressEnter { usleep(20_000); sendKeyCode(36) }
        return
    }

    let pb = NSPasteboard.general
    let saved = snapshotPasteboard(pb)
    defer { restorePasteboard(pb, saved: saved) }

    pb.clearContents()
    pb.setString(text, forType: .string)
    usleep(30_000)
    sendKeyCode(9, flags: .maskCommand)
    usleep(160_000)
    if pressEnter {
        sendKeyCode(36)
        usleep(40_000)
    }
}

func performHotkey(_ spec: String) -> Bool {
    let parts = spec.lowercased().split(separator: "+").map { String($0).trimmingCharacters(in: .whitespaces) }
    var flags: CGEventFlags = []
    var mainKey: CGKeyCode?
    for p in parts {
        switch p {
        case "cmd", "command", "meta": flags.insert(.maskCommand)
        case "ctrl", "control": flags.insert(.maskControl)
        case "alt", "opt", "option": flags.insert(.maskAlternate)
        case "shift": flags.insert(.maskShift)
        default:
            if let kc = keyMap[p] { mainKey = kc }
        }
    }
    guard let kc = mainKey else { return false }
    sendKeyCode(kc, flags: flags)
    return true
}
