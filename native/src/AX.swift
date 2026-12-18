import Foundation
import AppKit
import ApplicationServices

// MARK: - Monotonic Epoch Ref Cache with TTL + PID Binding + Stale Detection
struct CachedAXRef {
    let element: AXUIElement
    let pid: pid_t
    let appName: String
    let bundleId: String
    let role: String
    let label: String
    let path: String
    let createdAt: CFAbsoluteTime
}

var axRefCache: [String: CachedAXRef] = [:]
var axRefEpoch: Int = 1
var axRefSeq: Int = 0
let maxRefCacheSize = 1500
let refTTLSeconds: Double = 600.0 // 10 minutes

func pruneExpiredRefs() {
    let now = CFAbsoluteTimeGetCurrent()
    axRefCache = axRefCache.filter { (now - $0.value.createdAt) <= refTTLSeconds }
    if axRefCache.count >= maxRefCacheSize {
        // Evict oldest half and increment monotonic epoch so old refs NEVER collide
        let sorted = axRefCache.sorted { $0.value.createdAt < $1.value.createdAt }
        let dropCount = sorted.count / 2
        for i in 0..<dropCount {
            axRefCache.removeValue(forKey: sorted[i].key)
        }
        axRefEpoch += 1
        axRefSeq = 0
    }
}

func registerAXRef(_ elem: AXUIElement, pid: pid_t, appName: String, bundleId: String, role: String, label: String, path: String) -> String {
    if axRefCache.count >= maxRefCacheSize {
        pruneExpiredRefs()
    }
    axRefSeq += 1
    let ref = "@g\(axRefEpoch)e\(axRefSeq)"
    axRefCache[ref] = CachedAXRef(
        element: elem, pid: pid, appName: appName, bundleId: bundleId,
        role: role, label: label, path: path, createdAt: CFAbsoluteTimeGetCurrent()
    )
    return ref
}

func isElementAlive(_ elem: AXUIElement) -> Bool {
    var roleVal: CFTypeRef?
    return AXUIElementCopyAttributeValue(elem, kAXRoleAttribute as CFString, &roleVal) == .success
}

// MARK: - AX Attribute Helpers
func axString(_ elem: AXUIElement, _ attr: String) -> String? {
    var val: CFTypeRef?
    guard AXUIElementCopyAttributeValue(elem, attr as CFString, &val) == .success, let v = val else { return nil }
    if let s = v as? String { return s }
    if let n = v as? NSNumber { return n.stringValue }
    return nil
}

func axBool(_ elem: AXUIElement, _ attr: String) -> Bool? {
    var val: CFTypeRef?
    guard AXUIElementCopyAttributeValue(elem, attr as CFString, &val) == .success, let v = val else { return nil }
    if let b = v as? Bool { return b }
    if let n = v as? NSNumber { return n.boolValue }
    return nil
}

func axFrame(_ elem: AXUIElement) -> [String: Double]? {
    var posVal: CFTypeRef?
    var sizeVal: CFTypeRef?
    guard AXUIElementCopyAttributeValue(elem, kAXPositionAttribute as CFString, &posVal) == .success,
          AXUIElementCopyAttributeValue(elem, kAXSizeAttribute as CFString, &sizeVal) == .success,
          let pv = posVal, let sv = sizeVal else { return nil }
    var pt = CGPoint.zero
    var sz = CGSize.zero
    guard AXValueGetValue(pv as! AXValue, .cgPoint, &pt),
          AXValueGetValue(sv as! AXValue, .cgSize, &sz) else { return nil }
    return [
        "x": Double(pt.x), "y": Double(pt.y), "w": Double(sz.width), "h": Double(sz.height),
        "cx": Double(pt.x + sz.width / 2.0), "cy": Double(pt.y + sz.height / 2.0)
    ]
}

func axActions(_ elem: AXUIElement) -> [String] {
    var names: CFArray?
    if AXUIElementCopyActionNames(elem, &names) == .success, let arr = names as? [String] { return arr }
    return []
}

func axChildren(_ elem: AXUIElement) -> [AXUIElement] {
    var val: CFTypeRef?
    if AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute as CFString, &val) == .success,
       let arr = val as? [AXUIElement] { return arr }
    return []
}

let interactiveRoles: Set<String> = [
    "AXButton", "AXTextField", "AXTextArea", "AXMenuItem", "AXCheckBox",
    "AXPopUpButton", "AXLink", "AXTabGroup", "AXRadioButton", "AXSwitch",
    "AXSlider", "AXComboBox", "AXDisclosureTriangle", "AXIncrementor", "AXMenuButton"
]

let containerRolesForAggregate: Set<String> = [
    "AXRow", "AXCell", "AXGroup", "AXButton", "AXRadioButton", "AXCheckBox", "AXSwitch", "AXList"
]

func shortRole(_ role: String) -> String {
    return role.hasPrefix("AX") ? String(role.dropFirst(2)) : role
}

func axIdentifier(_ elem: AXUIElement) -> String {
    if let id = axString(elem, "AXIdentifier"), !id.isEmpty { return id }
    if let dom = axString(elem, "AXDOMIdentifier"), !dom.isEmpty { return dom }
    return ""
}

func aggregateSubtreeText(_ elem: AXUIElement, maxDepth: Int = 2, budget: inout Int) -> [String] {
    if maxDepth <= 0 || budget <= 0 { return [] }
    var texts: [String] = []
    for ch in axChildren(elem) {
        if budget <= 0 { break }
        budget -= 1
        let t = axString(ch, kAXTitleAttribute) ?? ""
        let d = axString(ch, kAXDescriptionAttribute) ?? ""
        let v = axString(ch, kAXValueAttribute) ?? ""
        for piece in [t, d, v] {
            let trimmed = piece.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty && trimmed.count <= 120 && !texts.contains(trimmed) {
                texts.append(trimmed)
            }
        }
        if maxDepth > 1 && texts.count < 6 {
            let sub = aggregateSubtreeText(ch, maxDepth: maxDepth - 1, budget: &budget)
            for s in sub where !texts.contains(s) && texts.count < 6 {
                texts.append(s)
            }
        }
    }
    return texts
}

struct AXCollectContext {
    var items: [[String: Any]] = []
    var totalVisited: Int = 0
    let pid: pid_t
    let appName: String
    let bundleId: String
    let maxItems: Int
    let maxDepth: Int
    let maxValLen: Int
    let interactiveOnly: Bool
    let aggregateChildren: Bool
    let filter: String?
    let roleFilter: String?
    let assignRefs: Bool
}

func collectAXNodes(_ elem: AXUIElement, depth: Int, ancestorPath: String, ctx: inout AXCollectContext) {
    if depth > ctx.maxDepth || ctx.items.count >= ctx.maxItems || ctx.totalVisited > 3500 { return }
    ctx.totalVisited += 1

    let role = axString(elem, kAXRoleAttribute) ?? ""
    let title = axString(elem, kAXTitleAttribute) ?? ""
    let desc = axString(elem, kAXDescriptionAttribute) ?? ""
    let val = axString(elem, kAXValueAttribute) ?? ""
    let ident = axIdentifier(elem)
    let actions = axActions(elem)
    let frame = axFrame(elem)
    let enabled = axBool(elem, kAXEnabledAttribute) ?? true
    let focused = axBool(elem, kAXFocusedAttribute) ?? false

    let ownText = [title, desc, val]
        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        .filter { !$0.isEmpty }
        .joined(separator: " ")

    var compositeText = ownText
    if ctx.aggregateChildren && containerRolesForAggregate.contains(role) && ownText.count < 80 {
        var budget = 16
        let sub = aggregateSubtreeText(elem, maxDepth: 2, budget: &budget)
        if !sub.isEmpty {
            let joinedSub = sub.joined(separator: " | ")
            compositeText = ownText.isEmpty ? joinedSub : "\(ownText) :: \(joinedSub)"
        }
    }

    let isInteractive = actions.contains("AXPress") || actions.contains("AXConfirm") || interactiveRoles.contains(role)
    let segName = !title.isEmpty ? "\(shortRole(role))(\(String(title.prefix(20))))" : shortRole(role)
    let curPath = ancestorPath.isEmpty ? segName : "\(ancestorPath)>\(segName)"

    let roleOk = (ctx.roleFilter == nil || ctx.roleFilter!.isEmpty) || role.lowercased() == ctx.roleFilter!.lowercased()
    let interOk = !ctx.interactiveOnly || isInteractive
    let textOk: Bool
    if let f = ctx.filter, !f.isEmpty {
        let fq = f.lowercased()
        textOk = compositeText.lowercased().contains(fq) || role.lowercased().contains(fq) || curPath.lowercased().contains(fq) || ident.lowercased().contains(fq)
    } else {
        textOk = !compositeText.isEmpty || isInteractive || !ident.isEmpty
    }

    if roleOk && interOk && textOk && (frame != nil || !compositeText.isEmpty) {
        let label = !title.isEmpty ? title : (!desc.isEmpty ? desc : String(compositeText.prefix(80)))
        var entry: [String: Any] = [
            "depth": depth,
            "role": role,
            "identifier": ident,
            "title": title,
            "desc": desc,
            "value": String(val.prefix(ctx.maxValLen)),
            "compositeText": String(compositeText.prefix(ctx.maxValLen)),
            "path": curPath,
            "interactive": isInteractive,
            "enabled": enabled,
            "focused": focused,
            "actions": actions
        ]
        if let f = frame { entry["frame"] = f }
        if ctx.assignRefs {
            entry["ref"] = registerAXRef(elem, pid: ctx.pid, appName: ctx.appName, bundleId: ctx.bundleId, role: role, label: label, path: curPath)
        }
        ctx.items.append(entry)
    }

    for child in axChildren(elem) {
        collectAXNodes(child, depth: depth + 1, ancestorPath: curPath, ctx: &ctx)
        if ctx.items.count >= ctx.maxItems { break }
    }
}

struct AXCandidate {
    let elem: AXUIElement
    let score: Double
    let role: String
    let identifier: String
    let title: String
    let desc: String
    let value: String
    let compositeText: String
    let path: String
    let actions: [String]
    let frame: [String: Double]?
    let interactive: Bool
    let enabled: Bool
    let focused: Bool
}

func scoreMatch(query: String, identifier: String, idFilter: String?, title: String, desc: String, val: String, composite: String, role: String, interactive: Bool, roleFilter: String?, pathHint: String?, path: String) -> Double {
    if let rf = roleFilter, !rf.isEmpty, role.lowercased() != rf.lowercased() { return 0 }
    if let idf = idFilter, !idf.isEmpty {
        if identifier.lowercased() != idf.lowercased() { return 0 }
    }

    let q = query.lowercased()
    var score: Double = 0
    let tl = title.lowercased()
    let dl = desc.lowercased()
    let vl = val.lowercased()
    let cl = composite.lowercased()
    let il = identifier.lowercased()

    if let idf = idFilter, !idf.isEmpty, il == idf.lowercased() {
        score = 120.0
    } else if q.isEmpty {
        score = (roleFilter != nil && !roleFilter!.isEmpty) ? 50.0 : 0.0
    } else if il == q {
        score = 110.0
    } else if tl == q || dl == q {
        score = 100.0
    } else if tl.hasPrefix(q) || dl.hasPrefix(q) {
        score = 88.0
    } else if tl.contains(q) || dl.contains(q) {
        score = 78.0
    } else if vl.contains(q) {
        score = 68.0
    } else if cl.contains(q) {
        score = 62.0
    } else {
        return 0
    }

    if interactive { score += 12.0 }
    if let ph = pathHint, !ph.isEmpty, path.lowercased().contains(ph.lowercased()) {
        score += 15.0
    }
    return score
}

func collectAXCandidates(_ elem: AXUIElement, depth: Int, maxDepth: Int, ancestorPath: String, query: String, idFilter: String?, roleFilter: String?, pathHint: String?, visited: inout Int, out: inout [AXCandidate]) {
    if depth > maxDepth || visited > 3500 { return }
    visited += 1

    let role = axString(elem, kAXRoleAttribute) ?? ""
    let title = axString(elem, kAXTitleAttribute) ?? ""
    let desc = axString(elem, kAXDescriptionAttribute) ?? ""
    let val = axString(elem, kAXValueAttribute) ?? ""
    let ident = axIdentifier(elem)
    let actions = axActions(elem)
    let enabled = axBool(elem, kAXEnabledAttribute) ?? true
    let focused = axBool(elem, kAXFocusedAttribute) ?? false
    let isInteractive = actions.contains("AXPress") || actions.contains("AXConfirm") || interactiveRoles.contains(role)
    let segName = !title.isEmpty ? "\(shortRole(role))(\(String(title.prefix(20))))" : shortRole(role)
    let curPath = ancestorPath.isEmpty ? segName : "\(ancestorPath)>\(segName)"

    let ownText = [title, desc, val].map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }.joined(separator: " ")
    var composite = ownText
    if containerRolesForAggregate.contains(role) && ownText.count < 80 {
        var budget = 14
        let sub = aggregateSubtreeText(elem, maxDepth: 2, budget: &budget)
        if !sub.isEmpty {
            composite = ownText.isEmpty ? sub.joined(separator: " | ") : "\(ownText) :: \(sub.joined(separator: " | "))"
        }
    }

    let sc = scoreMatch(query: query, identifier: ident, idFilter: idFilter, title: title, desc: desc, val: val, composite: composite, role: role, interactive: isInteractive, roleFilter: roleFilter, pathHint: pathHint, path: curPath)
    if sc > 0 {
        out.append(AXCandidate(
            elem: elem, score: sc, role: role, identifier: ident, title: title, desc: desc,
            value: String(val.prefix(160)), compositeText: String(composite.prefix(200)),
            path: curPath, actions: actions, frame: axFrame(elem),
            interactive: isInteractive, enabled: enabled, focused: focused
        ))
    }

    for ch in axChildren(elem) {
        collectAXCandidates(ch, depth: depth + 1, maxDepth: maxDepth, ancestorPath: curPath, query: query, idFilter: idFilter, roleFilter: roleFilter, pathHint: pathHint, visited: &visited, out: &out)
    }
}

func snapshotElementState(_ elem: AXUIElement) -> [String: Any] {
    return [
        "alive": isElementAlive(elem),
        "value": String((axString(elem, kAXValueAttribute) ?? "").prefix(160)),
        "title": axString(elem, kAXTitleAttribute) ?? "",
        "focused": axBool(elem, kAXFocusedAttribute) ?? false,
        "enabled": axBool(elem, kAXEnabledAttribute) ?? true,
        "selected": axBool(elem, kAXSelectedAttribute) ?? false
    ]
}

func performPressAndVerify(elem: AXUIElement, app: NSRunningApplication?, verify: Bool, requireChange: Bool, restoreCursor: Bool) -> [String: Any] {
    guard isElementAlive(elem) else {
        return ["ok": false, "code": "STALE_REF", "error": "Target AX element is no longer alive; re-run app_inspect or ax_find"]
    }
    let before = verify ? snapshotElementState(elem) : [:]
    let err = AXUIElementPerformAction(elem, kAXPressAction as CFString)
    var method = "AXPress"
    var foregroundRequired = false
    var extra: [String: Any] = [:]

    if err != .success {
        if let frame = axFrame(elem), let cx = frame["cx"], let cy = frame["cy"] {
            app?.activate(options: [.activateAllWindows])
            usleep(70_000)
            performClick(x: cx, y: cy, button: "left", clicks: 1, modifiers: [], restoreCursor: restoreCursor)
            method = "AXFrameClickFallback"
            foregroundRequired = true
            extra["cx"] = cx; extra["cy"] = cy
        } else {
            return ["ok": false, "error": "AXPress failed (code \(err.rawValue)) and no frame available"]
        }
    }

    var res: [String: Any] = [
        "ok": true,
        "method": method,
        "foregroundRequired": foregroundRequired,
        "title": axString(elem, kAXTitleAttribute) ?? "",
        "role": axString(elem, kAXRoleAttribute) ?? ""
    ]
    for (k, v) in extra { res[k] = v }

    if verify {
        usleep(80_000)
        let after = snapshotElementState(elem)
        let disappeared = (after["alive"] as? Bool == false)
        let changed = disappeared
            || (before["value"] as? String != after["value"] as? String)
            || (before["focused"] as? Bool != after["focused"] as? Bool)
            || (before["selected"] as? Bool != after["selected"] as? Bool)
            || (before["title"] as? String != after["title"] as? String)
        res["verification"] = ["before": before, "after": after, "stateChanged": changed, "elementDisappeared": disappeared]
        if requireChange && !changed {
            res["ok"] = false
            res["error"] = "Post-action verification failed: no observable element state change after press"
        }
    }
    return res
}

/// Trigger a macOS menu bar item by menu path, e.g. ["File", "New Window"] (zero coordinates).
func performMenuPath(app: NSRunningApplication, menuPath: [String]) -> [String: Any] {
    guard !menuPath.isEmpty else { return ["ok": false, "error": "Empty menuPath"] }
    let axApp = AXUIElementCreateApplication(app.processIdentifier)
    var mbVal: CFTypeRef?
    guard AXUIElementCopyAttributeValue(axApp, kAXMenuBarAttribute as CFString, &mbVal) == .success,
          let menuBar = mbVal else {
        return ["ok": false, "error": "Could not access AXMenuBar for \(app.localizedName ?? "")"]
    }
    var current: AXUIElement = (menuBar as! AXUIElement)
    for (idx, stepName) in menuPath.enumerated() {
        let q = stepName.lowercased()
        let children = axChildren(current)
        var hit: AXUIElement? = nil
        for ch in children {
            let t = (axString(ch, kAXTitleAttribute) ?? "").lowercased()
            if t == q || t.contains(q) { hit = ch; break }
        }
        guard let found = hit else {
            let avail = children.compactMap { axString($0, kAXTitleAttribute) }.filter { !$0.isEmpty }
            return ["ok": false, "error": "Menu step '\(stepName)' not found at level \(idx)", "available": Array(avail.prefix(20))]
        }
        if idx == menuPath.count - 1 {
            let err = AXUIElementPerformAction(found, kAXPressAction as CFString)
            return err == .success
                ? ["ok": true, "method": "AXMenuPress", "path": menuPath]
                : ["ok": false, "error": "AXPress on menu item '\(stepName)' failed (code \(err.rawValue))"]
        }
        // Step down into submenu (AXMenu child)
        let submenus = axChildren(found)
        if let menu = submenus.first {
            current = menu
        } else {
            return ["ok": false, "error": "No submenu under '\(stepName)'"]
        }
    }
    return ["ok": false, "error": "Menu traversal ended unexpectedly"]
}
