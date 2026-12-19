import Foundation
import AppKit
import CoreGraphics

// Ensure WindowServer / CoreGraphics connection is initialized before ScreenCaptureKit
func ensureAppKitInitialized() {
    _ = NSApplication.shared
}

// MARK: - JSON & IO Helpers
func toJSONString(_ obj: Any) -> String {
    guard let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]),
          let str = String(data: data, encoding: .utf8) else {
        return "{\"ok\":false,\"error\":\"json_encode_failed\"}"
    }
    return str
}

func emitLine(_ obj: Any) {
    let line = toJSONString(obj) + "\n"
    if let data = line.data(using: .utf8) {
        FileHandle.standardOutput.write(data)
    }
}

func logDiag(_ msg: String) {
    let line = "[gyzh-mac-core] \(msg)\n"
    if let data = line.data(using: .utf8) {
        FileHandle.standardError.write(data)
    }
}

// MARK: - Worker-Side Enforced Bundle-ID Security Policy (Defense in Depth)
struct WorkerPolicy {
    var mode: String = "balanced"
    var failClosed: Bool = false
    var blockedBundleIds: Set<String> = [
        "com.apple.keychainaccess",
        "com.1password.1password",
        "com.agilebits.onepassword7",
        "com.bitwarden.desktop",
        "org.keepassxc.keepassxc",
        "com.apple.passwords"
    ]
    var blockedNames: Set<String> = [
        "keychain access", "钥匙串访问", "1password", "bitwarden", "keepassxc", "passwords", "密码"
    ]
    var allowedBundleIds: Set<String> = []
    var allowedNames: Set<String> = []
}

var workerPolicy = WorkerPolicy()

func syncWorkerPolicy(from params: [String: Any]) {
    if let m = params["mode"] as? String { workerPolicy.mode = m.lowercased() }
    if let fc = params["failClosed"] as? Bool { workerPolicy.failClosed = fc }
    if let arr = params["blockedBundleIds"] as? [String] {
        workerPolicy.blockedBundleIds = Set(arr.map { $0.lowercased() })
    }
    if let arr = params["blockedNames"] as? [String] {
        workerPolicy.blockedNames = Set(arr.map { $0.lowercased() })
    }
    if let arr = params["allowedBundleIds"] as? [String] {
        workerPolicy.allowedBundleIds = Set(arr.map { $0.lowercased() })
    }
    if let arr = params["allowedNames"] as? [String] {
        workerPolicy.allowedNames = Set(arr.map { $0.lowercased() })
    }
}

func checkWorkerPolicyForApp(_ app: NSRunningApplication, isWrite: Bool) -> String? {
    if workerPolicy.failClosed && isWrite {
        return "Worker fail-closed policy denied write (policy.json error)"
    }
    let bid = (app.bundleIdentifier ?? "").lowercased()
    let name = (app.localizedName ?? "").lowercased()

    if !bid.isEmpty && workerPolicy.blockedBundleIds.contains(where: { bid == $0 || bid.contains($0) }) {
        return "Worker policy denied: protected bundleId '\(bid)'"
    }
    if !name.isEmpty && workerPolicy.blockedNames.contains(where: { name == $0 || name.contains($0) }) {
        return "Worker policy denied: protected app '\(app.localizedName ?? "")'"
    }
    if workerPolicy.mode == "strict" && isWrite {
        let bidOk = !bid.isEmpty && workerPolicy.allowedBundleIds.contains(where: { bid == $0 || bid.contains($0) })
        let nameOk = !name.isEmpty && workerPolicy.allowedNames.contains(where: { name == $0 || name.contains($0) })
        if !bidOk && !nameOk {
            return "Worker strict policy denied write to '\(app.localizedName ?? "")' (\(bid))"
        }
    }
    return nil
}

// MARK: - App, Window & Display Resolution
func findRunningApp(query: String) -> NSRunningApplication? {
    let apps = NSWorkspace.shared.runningApplications
    if let pid = Int32(query) {
        return apps.first(where: { $0.processIdentifier == pid })
    }
    let q = query.lowercased()
    if let app = apps.first(where: { ($0.bundleIdentifier ?? "").lowercased() == q }) { return app }
    if let app = apps.first(where: { ($0.localizedName ?? "").lowercased() == q }) { return app }
    let regular = apps.filter { $0.activationPolicy == .regular }
    if let app = regular.first(where: {
        ($0.localizedName ?? "").lowercased().contains(q) ||
        ($0.bundleIdentifier ?? "").lowercased().contains(q)
    }) { return app }
    return apps.first(where: {
        ($0.localizedName ?? "").lowercased().contains(q) ||
        ($0.bundleIdentifier ?? "").lowercased().contains(q)
    })
}

func getDisplaysInfo() -> [[String: Any]] {
    var count: UInt32 = 0
    CGGetActiveDisplayList(0, nil, &count)
    guard count > 0 else { return [] }
    var ids = [CGDirectDisplayID](repeating: 0, count: Int(count))
    CGGetActiveDisplayList(count, &ids, &count)
    let mainId = CGMainDisplayID()
    return ids.map { did in
        let b = CGDisplayBounds(did)
        let mode = CGDisplayCopyDisplayMode(did)
        let scale = (mode != nil && b.width > 0) ? Double(mode!.pixelWidth) / Double(b.width) : 1.0
        return [
            "displayId": Int(did),
            "isMain": did == mainId,
            "x": Double(b.origin.x),
            "y": Double(b.origin.y),
            "w": Double(b.size.width),
            "h": Double(b.size.height),
            "scale": round(scale * 100) / 100
        ]
    }
}

func getWindowsForPID(_ pid: pid_t) -> [[String: Any]] {
    guard let list = CGWindowListCopyWindowInfo([.optionAll, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] else {
        return []
    }
    var result: [[String: Any]] = []
    for w in list {
        guard let ownerPID = w[kCGWindowOwnerPID as String] as? pid_t, ownerPID == pid else { continue }
        let layer = w[kCGWindowLayer as String] as? Int ?? 0
        if layer != 0 { continue }
        let bounds = w[kCGWindowBounds as String] as? [String: Any] ?? [:]
        let width = bounds["Width"] as? Double ?? 0
        let height = bounds["Height"] as? Double ?? 0
        if width < 80 || height < 80 { continue }
        let onScreen = (w[kCGWindowIsOnscreen as String] as? Int ?? 0) != 0
        result.append([
            "windowId": w[kCGWindowNumber as String] as? Int ?? 0,
            "title": w[kCGWindowName as String] as? String ?? "",
            "x": bounds["X"] as? Double ?? 0,
            "y": bounds["Y"] as? Double ?? 0,
            "w": width,
            "h": height,
            "area": width * height,
            "onScreen": onScreen
        ])
    }
    result.sort { ($0["area"] as? Double ?? 0) > ($1["area"] as? Double ?? 0) }
    return result
}

/// Verify that global screen coordinate (x, y) actually belongs to an on-screen window of `targetApp`,
/// and is NOT occluded at that point by a protected/blocked app window (prevents label-spoofing clicks).
func verifyPointInAppWindow(x: Double, y: Double, targetApp: NSRunningApplication) -> (ok: Bool, code: String?, error: String?) {
    guard let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] else {
        return (false, "WINDOW_LIST_UNAVAILABLE", "Unable to query on-screen CGWindowList for coordinate ownership verification")
    }
    let targetPID = targetApp.processIdentifier
    let targetName = targetApp.localizedName ?? "pid:\(targetPID)"

    // CGWindowListCopyWindowInfo returns windows in front-to-back Z-order.
    for w in list {
        let layer = w[kCGWindowLayer as String] as? Int ?? 0
        if layer != 0 { continue }
        guard let ownerPID = w[kCGWindowOwnerPID as String] as? pid_t else { continue }
        let bounds = w[kCGWindowBounds as String] as? [String: Any] ?? [:]
        let wx = bounds["X"] as? Double ?? 0
        let wy = bounds["Y"] as? Double ?? 0
        let ww = bounds["Width"] as? Double ?? 0
        let wh = bounds["Height"] as? Double ?? 0
        if ww < 20 || wh < 20 { continue }

        let contains = (x >= wx && x <= wx + ww && y >= wy && y <= wy + wh)
        if !contains { continue }

        if ownerPID == targetPID {
            return (true, nil, nil)
        }
        // Strict Z-order: the very first visible window covering (x, y) is NOT targetApp,
        // so a real CGEvent click/drag at (x, y) would hit the occluding window instead.
        if let occluder = NSRunningApplication(processIdentifier: ownerPID) {
            if let denied = checkWorkerPolicyForApp(occluder, isWrite: true) {
                return (false, "OCCLUDED_BY_PROTECTED_APP", "Coordinate (\(Int(x)), \(Int(y))) is covered by protected window '\(occluder.localizedName ?? "")': \(denied)")
            }
            return (false, "OCCLUDED_BY_OTHER_WINDOW", "Coordinate (\(Int(x)), \(Int(y))) is covered by another window '\(occluder.localizedName ?? "pid:\(ownerPID)")' above '\(targetName)'")
        }
        return (false, "OCCLUDED_BY_OTHER_WINDOW", "Coordinate (\(Int(x)), \(Int(y))) is covered by another window (pid \(ownerPID)) above '\(targetName)'")
    }

    return (false, "COORD_OUT_OF_TARGET_WINDOW", "Coordinate (\(Int(x)), \(Int(y))) does not fall within any visible window of '\(targetName)' (pid \(targetPID))")
}
