import Foundation
import AppKit
import ApplicationServices

ensureAppKitInitialized()

func resolveAndCheckApp(_ q: String?, isWrite: Bool) -> (NSRunningApplication?, [String: Any]?) {
    guard let query = q, !query.isEmpty else {
        return (nil, ["ok": false, "error": "Missing app parameter"])
    }
    guard let app = findRunningApp(query: query) else {
        return (nil, ["ok": false, "error": "App not found: \(query)"])
    }
    if let denied = checkWorkerPolicyForApp(app, isWrite: isWrite) {
        return (nil, ["ok": false, "policy_denied": true, "error": denied])
    }
    return (app, nil)
}

func handleCommand(_ cmd: String, _ params: [String: Any]) -> [String: Any] {
    let t0 = CFAbsoluteTimeGetCurrent()
    var res = _dispatch(cmd, params)
    res["workerMs"] = round((CFAbsoluteTimeGetCurrent() - t0) * 10000) / 10
    return res
}

func _dispatch(_ cmd: String, _ params: [String: Any]) -> [String: Any] {
    switch cmd {
    case "ping":
        return [
            "ok": true, "pong": true, "version": "3.3.1",
            "visionWarmupDone": visionWarmupDone,
            "refEpoch": axRefEpoch,
            "cachedRefs": axRefCache.count,
            "pid": ProcessInfo.processInfo.processIdentifier
        ]

    case "policy-sync":
        syncWorkerPolicy(from: params)
        return ["ok": true, "mode": workerPolicy.mode, "blockedBundleIds": workerPolicy.blockedBundleIds.count]

    case "permissions":
        return [
            "ok": true,
            "accessibility": AXIsProcessTrusted(),
            "screenRecording": CGPreflightScreenCaptureAccess(),
            "visionWarmupDone": visionWarmupDone,
            "displays": getDisplaysInfo()
        ]

    case "frontmost":
        if let app = NSWorkspace.shared.frontmostApplication {
            return [
                "ok": true,
                "name": app.localizedName ?? "",
                "bundleId": app.bundleIdentifier ?? "",
                "pid": app.processIdentifier
            ]
        }
        return ["ok": false, "error": "No frontmost application"]

    case "list-apps":
        let apps = NSWorkspace.shared.runningApplications.filter { $0.activationPolicy == .regular }
        let list: [[String: Any]] = apps.map { app in
            let wins = getWindowsForPID(app.processIdentifier)
            return [
                "name": app.localizedName ?? "",
                "bundleId": app.bundleIdentifier ?? "",
                "pid": app.processIdentifier,
                "active": app.isActive,
                "windowCount": wins.count
            ]
        }
        return ["ok": true, "count": list.count, "apps": list]

    case "focus":
        let (app, err) = resolveAndCheckApp(params["app"] as? String, isWrite: true)
        if let e = err { return e }
        let ok = app!.activate(options: [.activateAllWindows])
        return ["ok": ok, "name": app!.localizedName ?? "", "bundleId": app!.bundleIdentifier ?? "", "pid": app!.processIdentifier]

    case "probe":
        let (app, err) = resolveAndCheckApp(params["app"] as? String, isWrite: false)
        if let e = err { return e }
        let a = app!
        let bundlePath = a.bundleURL?.path ?? ""
        let fm = FileManager.default
        let isElectron = fm.fileExists(atPath: "\(bundlePath)/Contents/Frameworks/Electron Framework.framework")
            || fm.fileExists(atPath: "\(bundlePath)/Contents/Frameworks/Chromium Embedded Framework.framework")
        var hasSdef = false
        if let resDir = a.bundleURL?.appendingPathComponent("Contents/Resources").path,
           let files = try? fm.contentsOfDirectory(atPath: resDir) {
            hasSdef = files.contains(where: { $0.hasSuffix(".sdef") })
        }
        let axApp = AXUIElementCreateApplication(a.processIdentifier)
        var ctx = AXCollectContext(
            pid: a.processIdentifier, appName: a.localizedName ?? "", bundleId: a.bundleIdentifier ?? "",
            maxItems: 50, maxDepth: 5, maxValLen: 120,
            interactiveOnly: false, aggregateChildren: false,
            filter: nil, roleFilter: nil, assignRefs: false
        )
        collectAXNodes(axApp, depth: 0, ancestorPath: "", ctx: &ctx)
        let wins = getWindowsForPID(a.processIdentifier)
        return [
            "ok": true,
            "name": a.localizedName ?? "",
            "bundleId": a.bundleIdentifier ?? "",
            "pid": a.processIdentifier,
            "bundlePath": bundlePath,
            "isElectronOrCEF": isElectron,
            "hasAppleScriptDictionary": hasSdef,
            "accessibilityTrusted": AXIsProcessTrusted(),
            "screenRecordingTrusted": CGPreflightScreenCaptureAccess(),
            "axSampleCount": ctx.items.count,
            "axTotalVisited": ctx.totalVisited,
            "windows": wins
        ]

    case "ax-tree":
        let (app, err) = resolveAndCheckApp(params["app"] as? String, isWrite: false)
        if let e = err { return e }
        let a = app!
        let axApp = AXUIElementCreateApplication(a.processIdentifier)
        var ctx = AXCollectContext(
            pid: a.processIdentifier, appName: a.localizedName ?? "", bundleId: a.bundleIdentifier ?? "",
            maxItems: params["max"] as? Int ?? 150,
            maxDepth: params["depth"] as? Int ?? 6,
            maxValLen: min(4000, max(60, params["maxValLen"] as? Int ?? 160)),
            interactiveOnly: params["interactiveOnly"] as? Bool ?? false,
            aggregateChildren: params["aggregate"] as? Bool ?? true,
            filter: params["filter"] as? String,
            roleFilter: params["role"] as? String,
            assignRefs: params["assignRefs"] as? Bool ?? true
        )
        collectAXNodes(axApp, depth: 0, ancestorPath: "", ctx: &ctx)
        return [
            "ok": true, "name": a.localizedName ?? "", "bundleId": a.bundleIdentifier ?? "",
            "pid": a.processIdentifier, "refEpoch": axRefEpoch,
            "count": ctx.items.count, "totalVisited": ctx.totalVisited, "items": ctx.items
        ]

    case "ax-find":
        let (app, err) = resolveAndCheckApp(params["app"] as? String, isWrite: false)
        if let e = err { return e }
        let a = app!
        let axApp = AXUIElementCreateApplication(a.processIdentifier)
        var visited = 0
        var cands: [AXCandidate] = []
        collectAXCandidates(
            axApp, depth: 0, maxDepth: params["depth"] as? Int ?? 8, ancestorPath: "",
            query: params["match"] as? String ?? "",
            idFilter: params["identifier"] as? String,
            roleFilter: params["role"] as? String,
            pathHint: params["pathHint"] as? String,
            visited: &visited, out: &cands
        )
        cands.sort { $0.score > $1.score }
        let topK = min(20, max(1, params["topK"] as? Int ?? 5))
        let top = Array(cands.prefix(topK))
        let serialized: [[String: Any]] = top.enumerated().map { (idx, c) in
            let label = !c.title.isEmpty ? c.title : (!c.desc.isEmpty ? c.desc : String(c.compositeText.prefix(80)))
            let ref = registerAXRef(c.elem, pid: a.processIdentifier, appName: a.localizedName ?? "", bundleId: a.bundleIdentifier ?? "", role: c.role, label: label, path: c.path)
            var d: [String: Any] = [
                "ref": ref, "score": c.score, "role": c.role, "identifier": c.identifier,
                "title": c.title, "desc": c.desc, "value": c.value, "compositeText": c.compositeText,
                "path": c.path, "interactive": c.interactive, "enabled": c.enabled, "focused": c.focused,
                "actions": c.actions,
                "locator": [
                    "role": c.role, "identifier": c.identifier, "title": c.title,
                    "pathHint": c.path, "nth": idx
                ]
            ]
            if let f = c.frame { d["frame"] = f }
            return d
        }
        return [
            "ok": !serialized.isEmpty,
            "app": a.localizedName ?? "",
            "bundleId": a.bundleIdentifier ?? "",
            "pid": a.processIdentifier,
            "totalMatched": cands.count,
            "ambiguous": cands.count >= 2 && (cands[0].score - cands[1].score) < 5.0,
            "candidates": serialized
        ]

    case "ax-act-ref":
        guard let ref = params["ref"] as? String, let cached = axRefCache[ref] else {
            return ["ok": false, "code": "STALE_REF", "error": "Unknown or expired ref '\(params["ref"] ?? "")'. Run app_inspect or ax_find again."]
        }
        if (CFAbsoluteTimeGetCurrent() - cached.createdAt) > refTTLSeconds || !isElementAlive(cached.element) {
            axRefCache.removeValue(forKey: ref)
            return ["ok": false, "code": "STALE_REF", "error": "Ref '\(ref)' is stale or expired; re-run app_inspect or ax_find."]
        }
        guard let app = NSRunningApplication(processIdentifier: cached.pid) else {
            axRefCache.removeValue(forKey: ref)
            return ["ok": false, "code": "STALE_REF", "error": "Target app (pid \(cached.pid)) exited."]
        }
        if let denied = checkWorkerPolicyForApp(app, isWrite: true) {
            return ["ok": false, "policy_denied": true, "error": denied]
        }
        let op = (params["op"] as? String ?? "press").lowercased()
        let verify = params["verify"] as? Bool ?? true
        let requireChange = params["requireChange"] as? Bool ?? false
        let restoreCursor = params["restoreCursor"] as? Bool ?? true

        if op == "press" {
            var res = performPressAndVerify(elem: cached.element, app: app, verify: verify, requireChange: requireChange, restoreCursor: restoreCursor)
            res["ref"] = ref; res["path"] = cached.path; res["pid"] = cached.pid; res["bundleId"] = cached.bundleId
            return res
        } else if op == "set_value" {
            let text = params["text"] as? String ?? ""
            let before = verify ? snapshotElementState(cached.element) : [:]
            let err = AXUIElementSetAttributeValue(cached.element, kAXValueAttribute as CFString, text as CFTypeRef)
            if err == .success {
                var res: [String: Any] = ["ok": true, "method": "AXSetValueByRef", "ref": ref, "length": text.count, "pid": cached.pid]
                if verify {
                    usleep(60_000)
                    let after = snapshotElementState(cached.element)
                    let verified = (after["value"] as? String ?? "").contains(String(text.prefix(20)))
                    res["verification"] = ["before": before, "after": after, "verified": verified]
                    if requireChange && !verified {
                        res["ok"] = false; res["error"] = "AXSetValue verification failed"
                    }
                }
                return res
            }
            return ["ok": false, "error": "AXSetValue failed on \(ref) (code \(err.rawValue))"]
        }
        return ["ok": false, "error": "Unknown op: \(op)"]

    case "ax-press":
        let (app, err) = resolveAndCheckApp(params["app"] as? String, isWrite: true)
        if let e = err { return e }
        let a = app!
        let match = params["match"] as? String ?? ""
        let allowAmbiguous = params["allowAmbiguous"] as? Bool ?? false
        let verify = params["verify"] as? Bool ?? true
        let requireChange = params["requireChange"] as? Bool ?? false
        let restoreCursor = params["restoreCursor"] as? Bool ?? true

        let axApp = AXUIElementCreateApplication(a.processIdentifier)
        var visited = 0
        var cands: [AXCandidate] = []
        collectAXCandidates(
            axApp, depth: 0, maxDepth: 8, ancestorPath: "",
            query: match, idFilter: params["identifier"] as? String,
            roleFilter: params["role"] as? String, pathHint: params["pathHint"] as? String,
            visited: &visited, out: &cands
        )
        cands.sort { $0.score > $1.score }
        guard let best = cands.first else {
            return ["ok": false, "error": "AX element matching '\(match)' not found (searched \(visited) nodes)"]
        }
        let isAmbiguous = cands.count >= 2 && (cands[0].score - cands[1].score) < 5.0
        if isAmbiguous && !allowAmbiguous {
            let preview: [[String: Any]] = cands.prefix(5).map { c in
                let label = !c.title.isEmpty ? c.title : (!c.desc.isEmpty ? c.desc : String(c.compositeText.prefix(60)))
                let ref = registerAXRef(c.elem, pid: a.processIdentifier, appName: a.localizedName ?? "", bundleId: a.bundleIdentifier ?? "", role: c.role, label: label, path: c.path)
                return ["ref": ref, "score": c.score, "role": c.role, "text": label, "path": c.path]
            }
            return ["ok": false, "code": "AMBIGUOUS_MATCH", "ambiguous": true, "error": "Multiple equally-ranked AX matches; pick one ref and call click_ref", "candidates": preview]
        }
        var res = performPressAndVerify(elem: best.elem, app: a, verify: verify, requireChange: requireChange, restoreCursor: restoreCursor)
        res["score"] = best.score; res["path"] = best.path; res["totalCandidates"] = cands.count; res["pid"] = a.processIdentifier
        return res

    case "ax-set-value":
        let (app, err) = resolveAndCheckApp(params["app"] as? String, isWrite: true)
        if let e = err { return e }
        let a = app!
        guard let text = params["text"] as? String else { return ["ok": false, "error": "Missing text"] }
        let verify = params["verify"] as? Bool ?? true
        let axApp = AXUIElementCreateApplication(a.processIdentifier)
        var visited = 0
        var cands: [AXCandidate] = []
        collectAXCandidates(
            axApp, depth: 0, maxDepth: 8, ancestorPath: "",
            query: params["match"] as? String ?? "",
            idFilter: params["identifier"] as? String,
            roleFilter: params["role"] as? String ?? "AXTextField",
            pathHint: params["pathHint"] as? String,
            visited: &visited, out: &cands
        )
        cands.sort { $0.score > $1.score }
        guard let best = cands.first else {
            return ["ok": false, "error": "AX text input not found"]
        }
        let before = verify ? snapshotElementState(best.elem) : [:]
        let setErr = AXUIElementSetAttributeValue(best.elem, kAXValueAttribute as CFString, text as CFTypeRef)
        if setErr == .success {
            var res: [String: Any] = ["ok": true, "method": "AXSetValue", "length": text.count, "path": best.path, "pid": a.processIdentifier]
            if verify {
                usleep(60_000)
                let after = snapshotElementState(best.elem)
                res["verification"] = ["before": before, "after": after, "verified": (after["value"] as? String ?? "").contains(String(text.prefix(20)))]
            }
            return res
        }
        if let frame = best.frame, let cx = frame["cx"], let cy = frame["cy"] {
            a.activate(options: [.activateAllWindows])
            usleep(70_000)
            performClick(x: cx, y: cy, button: "left", clicks: 1, modifiers: [], restoreCursor: true)
            usleep(40_000)
            performTypeText(text, pressEnter: params["enter"] as? Bool ?? false, forcePaste: false)
            return ["ok": true, "method": "AXClickTypeFallback", "foregroundRequired": true, "cx": cx, "cy": cy]
        }
        return ["ok": false, "error": "AXSetValue failed (\(setErr.rawValue))"]

    case "ax-menu":
        let (app, err) = resolveAndCheckApp(params["app"] as? String, isWrite: true)
        if let e = err { return e }
        guard let menuPath = params["menuPath"] as? [String], !menuPath.isEmpty else {
            return ["ok": false, "error": "Missing menuPath array"]
        }
        return performMenuPath(app: app!, menuPath: menuPath)

    case "ocr":
        if let q = params["app"] as? String, !q.isEmpty {
            let (_, err) = resolveAndCheckApp(q, isWrite: false)
            if let e = err { return e }
        }
        return performOCR(
            appQuery: params["app"] as? String,
            windowTitle: params["windowTitle"] as? String,
            langSpec: params["lang"] as? String ?? "zh-Hans,en-US",
            levelStr: params["level"] as? String ?? "accurate",
            filterStr: params["filter"] as? String,
            savePath: params["savePath"] as? String
        )

    case "capture":
        if let q = params["app"] as? String, !q.isEmpty {
            let (_, err) = resolveAndCheckApp(q, isWrite: false)
            if let e = err { return e }
        }
        guard let savePath = params["savePath"] as? String, !savePath.isEmpty else {
            return ["ok": false, "error": "Missing savePath"]
        }
        guard let cap = captureWithFallback(appQuery: params["app"] as? String, windowTitle: params["windowTitle"] as? String) else {
            return ["ok": false, "error": "Capture failed"]
        }
        let ok = saveCGImageAsPNG(cap.image, to: savePath)
        return [
            "ok": ok, "savePath": savePath, "method": cap.method,
            "bounds": ["x": Double(cap.bounds.origin.x), "y": Double(cap.bounds.origin.y), "w": Double(cap.bounds.width), "h": Double(cap.bounds.height)],
            "imageSize": ["w": cap.image.width, "h": cap.image.height]
        ]

    case "find-image":
        if let q = params["app"] as? String, !q.isEmpty {
            let (_, err) = resolveAndCheckApp(q, isWrite: false)
            if let e = err { return e }
        }
        guard let tpl = params["templatePath"] as? String, !tpl.isEmpty else {
            return ["ok": false, "error": "Missing templatePath"]
        }
        return performFindImage(
            appQuery: params["app"] as? String,
            windowTitle: params["windowTitle"] as? String,
            templatePath: tpl,
            threshold: params["threshold"] as? Double ?? 0.85
        )

    case "click":
        guard let x = params["x"] as? Double, let y = params["y"] as? Double else {
            return ["ok": false, "error": "Missing x/y"]
        }
        if let q = params["app"] as? String, !q.isEmpty {
            let (app, err) = resolveAndCheckApp(q, isWrite: true)
            if let e = err { return e }
            let check = verifyPointInAppWindow(x: x, y: y, targetApp: app!)
            if !check.ok {
                return [
                    "ok": false,
                    "policy_denied": true,
                    "code": check.code ?? "COORD_OUT_OF_TARGET_WINDOW",
                    "error": check.error ?? "Coordinate ownership verification failed"
                ]
            }
        }
        let btn = params["button"] as? String ?? "left"
        let clicks = params["clicks"] as? Int ?? 1
        let mods = params["modifiers"] as? [String] ?? []
        let restore = params["restoreCursor"] as? Bool ?? true
        performClick(x: x, y: y, button: btn, clicks: clicks, modifiers: mods, restoreCursor: restore)
        return ["ok": true, "x": x, "y": y, "button": btn, "clicks": clicks, "restoreCursor": restore, "foregroundRequired": true]

    case "drag":
        guard let x1 = params["x1"] as? Double, let y1 = params["y1"] as? Double,
              let x2 = params["x2"] as? Double, let y2 = params["y2"] as? Double else {
            return ["ok": false, "error": "Missing x1/y1/x2/y2"]
        }
        if let q = params["app"] as? String, !q.isEmpty {
            let (app, err) = resolveAndCheckApp(q, isWrite: true)
            if let e = err { return e }
            let checkStart = verifyPointInAppWindow(x: x1, y: y1, targetApp: app!)
            if !checkStart.ok {
                return [
                    "ok": false,
                    "policy_denied": true,
                    "code": checkStart.code ?? "COORD_OUT_OF_TARGET_WINDOW",
                    "error": checkStart.error ?? "Drag start coordinate ownership verification failed"
                ]
            }
            let checkEnd = verifyPointInAppWindow(x: x2, y: y2, targetApp: app!)
            if !checkEnd.ok {
                return [
                    "ok": false,
                    "policy_denied": true,
                    "code": checkEnd.code ?? "COORD_OUT_OF_TARGET_WINDOW",
                    "error": checkEnd.error ?? "Drag end coordinate ownership verification failed"
                ]
            }
        }
        performDrag(x1: x1, y1: y1, x2: x2, y2: y2, steps: params["steps"] as? Int ?? 16, durationMs: params["durationMs"] as? Int ?? 240)
        return ["ok": true, "from": [x1, y1], "to": [x2, y2], "foregroundRequired": true]

    case "scroll":
        if let q = params["app"] as? String, !q.isEmpty {
            let (_, err) = resolveAndCheckApp(q, isWrite: true)
            if let e = err { return e }
        }
        let dy = Int32(params["dy"] as? Int ?? -300)
        let dx = Int32(params["dx"] as? Int ?? 0)
        let unit = params["unit"] as? String ?? "pixel"
        performScroll(x: params["x"] as? Double, y: params["y"] as? Double, dy: dy, dx: dx, unit: unit)
        return ["ok": true, "dy": Int(dy), "dx": Int(dx), "unit": unit]

    case "type":
        if let q = params["app"] as? String, !q.isEmpty {
            let (_, err) = resolveAndCheckApp(q, isWrite: true)
            if let e = err { return e }
        }
        guard let text = params["text"] as? String else { return ["ok": false, "error": "Missing text"] }
        let enter = params["enter"] as? Bool ?? false
        let forcePaste = params["forcePaste"] as? Bool ?? false
        performTypeText(text, pressEnter: enter, forcePaste: forcePaste)
        return ["ok": true, "length": text.count, "enter": enter, "foregroundRequired": true]

    case "hotkey":
        if let q = params["app"] as? String, !q.isEmpty {
            let (_, err) = resolveAndCheckApp(q, isWrite: true)
            if let e = err { return e }
        }
        guard let keys = params["keys"] as? String else { return ["ok": false, "error": "Missing keys"] }
        let ok = performHotkey(keys)
        return ok ? ["ok": true, "keys": keys, "foregroundRequired": true] : ["ok": false, "error": "Unknown hotkey: \(keys)"]

    default:
        return ["ok": false, "error": "Unknown command: \(cmd)"]
    }
}

// MARK: - Main Entrypoint
let args = Array(CommandLine.arguments.dropFirst())
guard let firstCmd = args.first else {
    emitLine(["ok": false, "error": "Usage: gyzh-mac-core serve | <cmd> [--json '{...}']"])
    exit(1)
}

if firstCmd == "serve" {
    warmupVisionAsync()
    emitLine(["ok": true, "ready": true, "version": "3.3.1", "pid": ProcessInfo.processInfo.processIdentifier])
    while let line = readLine() {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { continue }
        guard let data = trimmed.data(using: .utf8),
              let req = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let cmd = req["cmd"] as? String else {
            emitLine(["ok": false, "error": "Invalid JSON request"])
            continue
        }
        let reqId = req["id"]
        let params = req["params"] as? [String: Any] ?? [:]
        if cmd == "shutdown" {
            var res: [String: Any] = ["ok": true, "shutdown": true]
            if let rid = reqId { res["id"] = rid }
            emitLine(res)
            exit(0)
        }
        var res = handleCommand(cmd, params)
        if let rid = reqId { res["id"] = rid }
        emitLine(res)
    }
    exit(0)
} else {
    var params: [String: Any] = [:]
    if let jIdx = args.firstIndex(of: "--json"), jIdx + 1 < args.count,
       let data = args[jIdx + 1].data(using: .utf8),
       let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
        params = parsed
    } else {
        var i = 1
        while i < args.count {
            let a = args[i]
            if a.hasPrefix("--") {
                let k = String(a.dropFirst(2))
                if i + 1 < args.count && !args[i + 1].hasPrefix("--") {
                    let v = args[i + 1]
                    if let d = Double(v), ["x", "y", "x1", "y1", "x2", "y2", "threshold"].contains(k) {
                        params[k] = d
                    } else if let n = Int(v), ["depth", "max", "maxValLen", "topK", "clicks", "dy", "dx", "steps", "durationMs"].contains(k) {
                        params[k] = n
                    } else if ["true", "false"].contains(v.lowercased()) {
                        params[k] = (v.lowercased() == "true")
                    } else {
                        params[k] = v
                    }
                    i += 2
                } else {
                    params[k] = true
                    i += 1
                }
            } else {
                i += 1
            }
        }
    }
    let res = handleCommand(firstCmd, params)
    emitLine(res)
    exit((res["ok"] as? Bool ?? false) ? 0 : 1)
}
