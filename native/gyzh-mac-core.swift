import Foundation
import AppKit
import ApplicationServices
import CoreGraphics
import ScreenCaptureKit
import Vision
import Accelerate

// Ensure WindowServer / CoreGraphics connection is initialized before ScreenCaptureKit
let _ = NSApplication.shared

// MARK: - JSON Serialization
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

// MARK: - App & Window Resolution
func findRunningApp(query: String) -> NSRunningApplication? {
    let apps = NSWorkspace.shared.runningApplications
    if let pid = Int32(query) {
        return apps.first(where: { $0.processIdentifier == pid })
    }
    let q = query.lowercased()
    if let app = apps.first(where: { ($0.localizedName ?? "").lowercased() == q }) { return app }
    if let app = apps.first(where: { ($0.bundleIdentifier ?? "").lowercased() == q }) { return app }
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

// MARK: - Zero-Copy GPU Capture (ScreenCaptureKit + screencapture fallback)
struct CaptureResult {
    let image: CGImage
    let bounds: CGRect
    let method: String
}

func captureWithSCK(appQuery: String?, windowTitle: String?) -> CaptureResult? {
    let sem = DispatchSemaphore(value: 0)
    var out: CaptureResult? = nil

    Task {
        defer { sem.signal() }
        do {
            let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: false)
            if let q = appQuery, !q.isEmpty {
                guard let app = findRunningApp(query: q) else { return }
                let pid = app.processIdentifier
                var candidates = content.windows.filter {
                    $0.owningApplication?.processID == pid &&
                    $0.windowLayer == 0 &&
                    $0.frame.width >= 100 && $0.frame.height >= 100
                }
                if let wt = windowTitle, !wt.isEmpty {
                    let filtered = candidates.filter { ($0.title ?? "").lowercased().contains(wt.lowercased()) }
                    if !filtered.isEmpty { candidates = filtered }
                }
                candidates.sort { ($0.frame.width * $0.frame.height) > ($1.frame.width * $1.frame.height) }
                guard let win = candidates.first else { return }

                let filter = SCContentFilter(desktopIndependentWindow: win)
                let cfg = SCStreamConfiguration()
                cfg.width = max(1, Int(win.frame.width))
                cfg.height = max(1, Int(win.frame.height))
                cfg.scalesToFit = true
                cfg.showsCursor = false
                let img = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: cfg)
                out = CaptureResult(image: img, bounds: win.frame, method: "ScreenCaptureKit")
            } else {
                guard let display = content.displays.first else { return }
                let filter = SCContentFilter(display: display, excludingWindows: [])
                let cfg = SCStreamConfiguration()
                cfg.width = display.width
                cfg.height = display.height
                cfg.scalesToFit = true
                cfg.showsCursor = false
                let img = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: cfg)
                let rect = CGRect(x: 0, y: 0, width: display.width, height: display.height)
                out = CaptureResult(image: img, bounds: rect, method: "ScreenCaptureKit")
            }
        } catch {
            out = nil
        }
    }
    _ = sem.wait(timeout: .now() + 5.0)
    return out
}

func captureWithFallback(appQuery: String?, windowTitle: String?) -> CaptureResult? {
    if let sck = captureWithSCK(appQuery: appQuery, windowTitle: windowTitle) {
        return sck
    }
    // Fallback to screencapture CLI
    var windowId: Int = 0
    var bounds = CGDisplayBounds(CGMainDisplayID())
    if let q = appQuery, !q.isEmpty {
        guard let app = findRunningApp(query: q) else { return nil }
        let wins = getWindowsForPID(app.processIdentifier)
        guard let first = wins.first,
              let wid = first["windowId"] as? Int,
              let x = first["x"] as? Double, let y = first["y"] as? Double,
              let w = first["w"] as? Double, let h = first["h"] as? Double else {
            return nil
        }
        windowId = wid
        bounds = CGRect(x: x, y: y, width: w, height: h)
    }
    let tmp = "/tmp/gyzh_cap_\(ProcessInfo.processInfo.processIdentifier)_\(Int.random(in: 1000...9999)).png"
    defer { try? FileManager.default.removeItem(atPath: tmp) }
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
    proc.arguments = windowId > 0 ? ["-x", "-o", "-l", "\(windowId)", tmp] : ["-x", tmp]
    guard (try? proc.run()) != nil else { return nil }
    proc.waitUntilExit()
    guard proc.terminationStatus == 0,
          let nsImg = NSImage(contentsOfFile: tmp),
          let cgImg = nsImg.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
        return nil
    }
    return CaptureResult(image: cgImg, bounds: bounds, method: "screencapture_fallback")
}

func saveCGImageAsPNG(_ img: CGImage, to path: String) -> Bool {
    let url = URL(fileURLWithPath: path)
    try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    let rep = NSBitmapImageRep(cgImage: img)
    guard let data = rep.representation(using: .png, properties: [:]) else { return false }
    return (try? data.write(to: url)) != nil
}

// MARK: - Apple Silicon NPU OCR (Warm Cached)
var visionWarmupDone = false

func warmupVisionAsync() {
    DispatchQueue.global(qos: .utility).async {
        let cs = CGColorSpaceCreateDeviceGray()
        if let ctx = CGContext(data: nil, width: 64, height: 32, bitsPerComponent: 8, bytesPerRow: 64, space: cs, bitmapInfo: 0),
           let img = ctx.makeImage() {
            let req = VNRecognizeTextRequest()
            req.recognitionLevel = .accurate
            req.recognitionLanguages = ["zh-Hans", "en-US"]
            req.usesLanguageCorrection = true
            let h = VNImageRequestHandler(cgImage: img, options: [:])
            try? h.perform([req])
            visionWarmupDone = true
        }
    }
}

func performOCR(appQuery: String?, windowTitle: String?, langSpec: String, levelStr: String, filterStr: String?, savePath: String?) -> [String: Any] {
    let t0 = CFAbsoluteTimeGetCurrent()
    guard let cap = captureWithFallback(appQuery: appQuery, windowTitle: windowTitle) else {
        return ["ok": false, "error": "Capture failed (check app window visibility or Screen Recording permission)"]
    }
    let tCap = CFAbsoluteTimeGetCurrent()
    if let sp = savePath, !sp.isEmpty {
        _ = saveCGImageAsPNG(cap.image, to: sp)
    }

    let req = VNRecognizeTextRequest()
    let useFast = levelStr.lowercased() == "fast"
    req.recognitionLevel = useFast ? .fast : .accurate
    req.usesLanguageCorrection = !useFast
    req.recognitionLanguages = langSpec.split(separator: ",").map { String($0) }

    let handler = VNImageRequestHandler(cgImage: cap.image, options: [:])
    do {
        try handler.perform([req])
    } catch {
        return ["ok": false, "error": "Vision OCR failed: \(error.localizedDescription)"]
    }
    let tEnd = CFAbsoluteTimeGetCurrent()

    let ox = Double(cap.bounds.origin.x)
    let oy = Double(cap.bounds.origin.y)
    let ow = Double(cap.bounds.size.width)
    let oh = Double(cap.bounds.size.height)
    let fq = (filterStr ?? "").lowercased()

    var items: [[String: Any]] = []
    for obs in req.results ?? [] {
        guard let top = obs.topCandidates(1).first else { continue }
        if !fq.isEmpty && !top.string.lowercased().contains(fq) { continue }
        let bb = obs.boundingBox
        let sx = ox + Double(bb.origin.x) * ow
        let sy = oy + (1.0 - Double(bb.origin.y + bb.size.height)) * oh
        let sw = Double(bb.size.width) * ow
        let sh = Double(bb.size.height) * oh
        items.append([
            "text": top.string,
            "confidence": round(Double(top.confidence) * 1000) / 1000,
            "x": round(sx * 10) / 10,
            "y": round(sy * 10) / 10,
            "w": round(sw * 10) / 10,
            "h": round(sh * 10) / 10,
            "cx": round((sx + sw / 2.0) * 10) / 10,
            "cy": round((sy + sh / 2.0) * 10) / 10
        ])
    }

    return [
        "ok": true,
        "captureMethod": cap.method,
        "level": useFast ? "fast" : "accurate",
        "captureMs": round((tCap - t0) * 10000) / 10,
        "ocrMs": round((tEnd - tCap) * 10000) / 10,
        "totalMs": round((tEnd - t0) * 10000) / 10,
        "imageSize": ["w": cap.image.width, "h": cap.image.height],
        "bounds": ["x": ox, "y": oy, "w": ow, "h": oh],
        "count": items.count,
        "items": items
    ]
}

// MARK: - Native Accelerate (vDSP) Pyramid NCC Template Matching (Zero OpenCV Dependency)
struct GrayBuffer {
    let width: Int
    let height: Int
    let pixels: [Float]
}

func toGrayBuffer(_ img: CGImage, scale: Double = 1.0) -> GrayBuffer? {
    let w = max(1, Int(round(Double(img.width) * scale)))
    let h = max(1, Int(round(Double(img.height) * scale)))
    var bytes = [UInt8](repeating: 0, count: w * h)
    let cs = CGColorSpaceCreateDeviceGray()
    guard let ctx = CGContext(data: &bytes, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w, space: cs, bitmapInfo: 0) else {
        return nil
    }
    ctx.interpolationQuality = .medium
    ctx.draw(img, in: CGRect(x: 0, y: 0, width: w, height: h))
    var floats = [Float](repeating: 0, count: w * h)
    vDSP_vfltu8(bytes, 1, &floats, 1, vDSP_Length(w * h))
    return GrayBuffer(width: w, height: h, pixels: floats)
}

func nccScore(src: GrayBuffer, tplZeroMean: [Float], tplNorm: Float, tw: Int, th: Int, x: Int, y: Int) -> Float {
    let n = tw * th
    var patch = [Float](repeating: 0, count: n)
    for row in 0..<th {
        let sOff = (y + row) * src.width + x
        let pOff = row * tw
        _ = patch.withUnsafeMutableBufferPointer { dst in
            src.pixels.withUnsafeBufferPointer { sBuf in
                memcpy(dst.baseAddress! + pOff, sBuf.baseAddress! + sOff, tw * MemoryLayout<Float>.size)
            }
        }
    }
    var mean: Float = 0
    vDSP_meanv(patch, 1, &mean, vDSP_Length(n))
    var negMean = -mean
    vDSP_vsadd(patch, 1, &negMean, &patch, 1, vDSP_Length(n))
    var pSq: Float = 0
    vDSP_dotpr(patch, 1, patch, 1, &pSq, vDSP_Length(n))
    let pNorm = sqrt(pSq)
    if pNorm < 1e-3 || tplNorm < 1e-3 { return 0 }
    var dot: Float = 0
    vDSP_dotpr(patch, 1, tplZeroMean, 1, &dot, vDSP_Length(n))
    return dot / (pNorm * tplNorm)
}

func prepareZeroMeanTemplate(_ tpl: GrayBuffer) -> ([Float], Float) {
    let n = tpl.pixels.count
    var mean: Float = 0
    vDSP_meanv(tpl.pixels, 1, &mean, vDSP_Length(n))
    var zm = [Float](repeating: 0, count: n)
    var negMean = -mean
    vDSP_vsadd(tpl.pixels, 1, &negMean, &zm, 1, vDSP_Length(n))
    var sq: Float = 0
    vDSP_dotpr(zm, 1, zm, 1, &sq, vDSP_Length(n))
    return (zm, sqrt(sq))
}

func performFindImage(appQuery: String?, windowTitle: String?, templatePath: String, threshold: Double) -> [String: Any] {
    let t0 = CFAbsoluteTimeGetCurrent()
    guard let tplNS = NSImage(contentsOfFile: templatePath),
          let tplCG = tplNS.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
        return ["ok": false, "error": "Failed to load template image: \(templatePath)"]
    }
    guard let cap = captureWithFallback(appQuery: appQuery, windowTitle: windowTitle) else {
        return ["ok": false, "error": "Capture failed"]
    }
    guard let srcFull = toGrayBuffer(cap.image, scale: 1.0),
          let tplFull = toGrayBuffer(tplCG, scale: 1.0) else {
        return ["ok": false, "error": "Grayscale conversion failed"]
    }
    if tplFull.width > srcFull.width || tplFull.height > srcFull.height {
        return ["ok": false, "error": "Template (\(tplFull.width)x\(tplFull.height)) larger than target (\(srcFull.width)x\(srcFull.height))"]
    }

    // Two-stage pyramid search: 0.25x coarse (if template >= 16px) -> 1.0x fine refinement
    let usePyramid = tplFull.width >= 16 && tplFull.height >= 16 && srcFull.width >= 200 && srcFull.height >= 200
    var candidates: [(x: Int, y: Int, score: Float)] = []

    if usePyramid,
       let srcCoarse = toGrayBuffer(cap.image, scale: 0.25),
       let tplCoarse = toGrayBuffer(tplCG, scale: 0.25),
       tplCoarse.width >= 4, tplCoarse.height >= 4 {
        let (tzm, tnorm) = prepareZeroMeanTemplate(tplCoarse)
        let maxX = srcCoarse.width - tplCoarse.width
        let maxY = srcCoarse.height - tplCoarse.height
        for y in 0...maxY {
            for x in 0...maxX {
                let s = nccScore(src: srcCoarse, tplZeroMean: tzm, tplNorm: tnorm, tw: tplCoarse.width, th: tplCoarse.height, x: x, y: y)
                if candidates.count < 8 {
                    candidates.append((x * 4, y * 4, s))
                    candidates.sort { $0.score > $1.score }
                } else if s > candidates.last!.score {
                    candidates[candidates.count - 1] = (x * 4, y * 4, s)
                    candidates.sort { $0.score > $1.score }
                }
            }
        }
    }

    let (tzmFull, tnormFull) = prepareZeroMeanTemplate(tplFull)
    let maxFX = srcFull.width - tplFull.width
    let maxFY = srcFull.height - tplFull.height
    var bestScore: Float = -1.0
    var bestX = 0
    var bestY = 0

    if !candidates.isEmpty {
        let radius = 6
        for c in candidates {
            let x0 = max(0, c.x - radius)
            let x1 = min(maxFX, c.x + radius)
            let y0 = max(0, c.y - radius)
            let y1 = min(maxFY, c.y + radius)
            for y in y0...y1 {
                for x in x0...x1 {
                    let s = nccScore(src: srcFull, tplZeroMean: tzmFull, tplNorm: tnormFull, tw: tplFull.width, th: tplFull.height, x: x, y: y)
                    if s > bestScore {
                        bestScore = s; bestX = x; bestY = y
                    }
                }
            }
        }
    } else {
        let step = 2
        for y in stride(from: 0, through: maxFY, by: step) {
            for x in stride(from: 0, through: maxFX, by: step) {
                let s = nccScore(src: srcFull, tplZeroMean: tzmFull, tplNorm: tnormFull, tw: tplFull.width, th: tplFull.height, x: x, y: y)
                if s > bestScore { bestScore = s; bestX = x; bestY = y }
            }
        }
    }

    let scaleX = Double(cap.bounds.width) / Double(srcFull.width)
    let scaleY = Double(cap.bounds.height) / Double(srcFull.height)
    let sx = Double(cap.bounds.origin.x) + Double(bestX) * scaleX
    let sy = Double(cap.bounds.origin.y) + Double(bestY) * scaleY
    let sw = Double(tplFull.width) * scaleX
    let sh = Double(tplFull.height) * scaleY
    let elapsed = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
    let matched = Double(bestScore) >= threshold

    return [
        "ok": matched,
        "matched": matched,
        "score": round(Double(bestScore) * 10000) / 10000,
        "threshold": threshold,
        "elapsedMs": round(elapsed * 10) / 10,
        "x": round(sx * 10) / 10,
        "y": round(sy * 10) / 10,
        "w": round(sw * 10) / 10,
        "h": round(sh * 10) / 10,
        "cx": round((sx + sw / 2.0) * 10) / 10,
        "cy": round((sy + sh / 2.0) * 10) / 10
    ]
}

// MARK: - AXUIElement Helpers
func axString(_ elem: AXUIElement, _ attr: String) -> String? {
    var val: CFTypeRef?
    guard AXUIElementCopyAttributeValue(elem, attr as CFString, &val) == .success, let v = val else { return nil }
    if let s = v as? String { return s }
    if let n = v as? NSNumber { return n.stringValue }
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

struct AXCollectContext {
    var items: [[String: Any]] = []
    var totalVisited: Int = 0
    let maxItems: Int
    let maxDepth: Int
    let maxValLen: Int
    let filter: String?
    let roleFilter: String?
}

func collectAXNodes(_ elem: AXUIElement, depth: Int, ctx: inout AXCollectContext) {
    if depth > ctx.maxDepth || ctx.items.count >= ctx.maxItems || ctx.totalVisited > 3000 { return }
    ctx.totalVisited += 1
    let role = axString(elem, kAXRoleAttribute) ?? ""
    let title = axString(elem, kAXTitleAttribute) ?? ""
    let desc = axString(elem, kAXDescriptionAttribute) ?? ""
    let val = axString(elem, kAXValueAttribute) ?? ""
    let actions = axActions(elem)
    let frame = axFrame(elem)

    let combined = "\(title) \(desc) \(val)".trimmingCharacters(in: .whitespacesAndNewlines)
    let isInteractive = actions.contains("AXPress") || role == "AXButton" || role == "AXTextField" || role == "AXTextArea" || role == "AXMenuItem" || role == "AXCheckBox" || role == "AXPopUpButton" || role == "AXLink" || role == "AXTabGroup" || role == "AXRadioButton"

    let roleOk = (ctx.roleFilter == nil || ctx.roleFilter!.isEmpty) || role.lowercased() == ctx.roleFilter!.lowercased()
    let textOk: Bool
    if let f = ctx.filter, !f.isEmpty {
        textOk = combined.lowercased().contains(f.lowercased()) || role.lowercased().contains(f.lowercased())
    } else {
        textOk = !combined.isEmpty || isInteractive
    }

    if roleOk && textOk && (frame != nil || !combined.isEmpty) {
        var entry: [String: Any] = [
            "depth": depth, "role": role, "title": title, "desc": desc,
            "value": String(val.prefix(ctx.maxValLen)), "actions": actions
        ]
        if let f = frame { entry["frame"] = f }
        ctx.items.append(entry)
    }
    for child in axChildren(elem) {
        collectAXNodes(child, depth: depth + 1, ctx: &ctx)
        if ctx.items.count >= ctx.maxItems { break }
    }
}

func findAXElement(_ elem: AXUIElement, match: String, roleFilter: String?, depth: Int, maxDepth: Int, visited: inout Int) -> AXUIElement? {
    if depth > maxDepth || visited > 3000 { return nil }
    visited += 1
    let role = axString(elem, kAXRoleAttribute) ?? ""
    let title = axString(elem, kAXTitleAttribute) ?? ""
    let desc = axString(elem, kAXDescriptionAttribute) ?? ""
    let val = axString(elem, kAXValueAttribute) ?? ""
    let q = match.lowercased()
    let textMatch = q.isEmpty || title.lowercased().contains(q) || desc.lowercased().contains(q) || val.lowercased().contains(q)
    let roleMatch = (roleFilter == nil || roleFilter!.isEmpty) || role.lowercased() == roleFilter!.lowercased()
    if textMatch && roleMatch && (!q.isEmpty || (roleFilter != nil && !roleFilter!.isEmpty)) {
        return elem
    }
    for child in axChildren(elem) {
        if let found = findAXElement(child, match: match, roleFilter: roleFilter, depth: depth + 1, maxDepth: maxDepth, visited: &visited) {
            return found
        }
    }
    return nil
}

// MARK: - Input Injection (CGEvent: Click / Drag / Scroll / Type / Hotkey)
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

func performClick(x: Double, y: Double, button: String, clicks: Int, modifiers: [String], restoreCursor: Bool = false) {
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

func performScroll(x: Double?, y: Double?, dy: Int32, dx: Int32) {
    if let px = x, let py = y {
        CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: CGPoint(x: px, y: py), mouseButton: .left)?.post(tap: .cghidEventTap)
        usleep(15_000)
    }
    if let ev = CGEvent(scrollWheelEvent2Source: nil, units: .pixel, wheelCount: 2, wheel1: dy, wheel2: dx, wheel3: 0) {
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

func performTypeText(_ text: String, pressEnter: Bool, forcePaste: Bool) {
    let isSimpleASCII = !forcePaste && text.utf8.allSatisfy { $0 >= 32 && $0 <= 126 } && text.count <= 64
    if isSimpleASCII {
        for scalar in text.utf16 {
            var ch = scalar
            if let down = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: true),
               let up = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false) {
                down.keyboardSetUnicodeString(stringLength: 1, unicodeString: &ch)
                up.keyboardSetUnicodeString(stringLength: 1, unicodeString: &ch)
                down.post(tap: .cghidEventTap)
                up.post(tap: .cghidEventTap)
                usleep(8_000)
            }
        }
        if pressEnter { usleep(20_000); sendKeyCode(36) }
        return
    }
    // Unicode/Chinese safe paste with generous delay so target app consumes pasteboard before restore
    let pb = NSPasteboard.general
    let prev = pb.string(forType: .string)
    pb.clearContents()
    pb.setString(text, forType: .string)
    usleep(30_000)
    sendKeyCode(9, flags: .maskCommand)
    usleep(150_000)
    if pressEnter {
        sendKeyCode(36)
        usleep(40_000)
    }
    if let p = prev {
        pb.clearContents()
        pb.setString(p, forType: .string)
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

// MARK: - Unified Command Handler (used by both Serve Worker & One-Shot CLI)
func handleCommand(_ cmd: String, _ params: [String: Any]) -> [String: Any] {
    switch cmd {
    case "ping":
        return ["ok": true, "pong": true, "visionWarmupDone": visionWarmupDone, "pid": ProcessInfo.processInfo.processIdentifier]

    case "permissions":
        return [
            "ok": true,
            "accessibility": AXIsProcessTrusted(),
            "screenRecording": CGPreflightScreenCaptureAccess(),
            "visionWarmupDone": visionWarmupDone
        ]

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
        guard let q = params["app"] as? String, !q.isEmpty else { return ["ok": false, "error": "Missing app"] }
        guard let app = findRunningApp(query: q) else { return ["ok": false, "error": "App not found: \(q)"] }
        let ok = app.activate(options: [.activateAllWindows])
        return ["ok": ok, "name": app.localizedName ?? "", "pid": app.processIdentifier]

    case "probe":
        guard let q = params["app"] as? String, !q.isEmpty else { return ["ok": false, "error": "Missing app"] }
        guard let app = findRunningApp(query: q) else { return ["ok": false, "error": "App not found: \(q)"] }
        let bundlePath = app.bundleURL?.path ?? ""
        let fm = FileManager.default
        let isElectron = fm.fileExists(atPath: "\(bundlePath)/Contents/Frameworks/Electron Framework.framework")
            || fm.fileExists(atPath: "\(bundlePath)/Contents/Frameworks/Chromium Embedded Framework.framework")
        var hasSdef = false
        if let resDir = app.bundleURL?.appendingPathComponent("Contents/Resources").path,
           let files = try? fm.contentsOfDirectory(atPath: resDir) {
            hasSdef = files.contains(where: { $0.hasSuffix(".sdef") })
        }
        let axApp = AXUIElementCreateApplication(app.processIdentifier)
        var ctx = AXCollectContext(maxItems: 50, maxDepth: 5, maxValLen: 120, filter: nil, roleFilter: nil)
        collectAXNodes(axApp, depth: 0, ctx: &ctx)
        let wins = getWindowsForPID(app.processIdentifier)
        return [
            "ok": true,
            "name": app.localizedName ?? "",
            "bundleId": app.bundleIdentifier ?? "",
            "pid": app.processIdentifier,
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
        guard let q = params["app"] as? String, !q.isEmpty else { return ["ok": false, "error": "Missing app"] }
        guard let app = findRunningApp(query: q) else { return ["ok": false, "error": "App not found: \(q)"] }
        let depth = params["depth"] as? Int ?? 6
        let maxItems = params["max"] as? Int ?? 120
        let maxValLen = min(4000, max(60, params["maxValLen"] as? Int ?? 120))
        let filter = params["filter"] as? String
        let role = params["role"] as? String
        let axApp = AXUIElementCreateApplication(app.processIdentifier)
        var ctx = AXCollectContext(maxItems: maxItems, maxDepth: depth, maxValLen: maxValLen, filter: filter, roleFilter: role)
        collectAXNodes(axApp, depth: 0, ctx: &ctx)
        return ["ok": true, "name": app.localizedName ?? "", "pid": app.processIdentifier, "count": ctx.items.count, "items": ctx.items]

    case "ax-press":
        guard let q = params["app"] as? String, let match = params["match"] as? String else {
            return ["ok": false, "error": "Missing app or match"]
        }
        let role = params["role"] as? String
        guard let app = findRunningApp(query: q) else { return ["ok": false, "error": "App not found: \(q)"] }
        let axApp = AXUIElementCreateApplication(app.processIdentifier)
        var visited = 0
        guard let elem = findAXElement(axApp, match: match, roleFilter: role, depth: 0, maxDepth: 8, visited: &visited) else {
            return ["ok": false, "error": "AX element matching '\(match)' not found"]
        }
        let err = AXUIElementPerformAction(elem, kAXPressAction as CFString)
        if err == .success {
            return ["ok": true, "method": "AXPress", "title": axString(elem, kAXTitleAttribute) ?? "", "role": axString(elem, kAXRoleAttribute) ?? ""]
        } else if let frame = axFrame(elem), let cx = frame["cx"], let cy = frame["cy"] {
            app.activate(options: [.activateAllWindows])
            usleep(80_000)
            performClick(x: cx, y: cy, button: "left", clicks: 1, modifiers: [])
            return ["ok": true, "method": "AXFrameClickFallback", "cx": cx, "cy": cy]
        }
        return ["ok": false, "error": "AXPress failed (\(err.rawValue)) and no frame"]

    case "ax-set-value":
        guard let q = params["app"] as? String, let text = params["text"] as? String else {
            return ["ok": false, "error": "Missing app or text"]
        }
        let match = params["match"] as? String ?? ""
        let role = params["role"] as? String ?? "AXTextField"
        guard let app = findRunningApp(query: q) else { return ["ok": false, "error": "App not found: \(q)"] }
        let axApp = AXUIElementCreateApplication(app.processIdentifier)
        var visited = 0
        guard let elem = findAXElement(axApp, match: match, roleFilter: role, depth: 0, maxDepth: 8, visited: &visited) else {
            return ["ok": false, "error": "AX text input not found (match='\(match)', role='\(role)')"]
        }
        let err = AXUIElementSetAttributeValue(elem, kAXValueAttribute as CFString, text as CFTypeRef)
        if err == .success {
            return ["ok": true, "method": "AXSetValue", "length": text.count]
        }
        if let frame = axFrame(elem), let cx = frame["cx"], let cy = frame["cy"] {
            app.activate(options: [.activateAllWindows])
            usleep(80_000)
            performClick(x: cx, y: cy, button: "left", clicks: 1, modifiers: [])
            usleep(40_000)
            performTypeText(text, pressEnter: params["enter"] as? Bool ?? false, forcePaste: false)
            return ["ok": true, "method": "AXClickTypeFallback", "cx": cx, "cy": cy]
        }
        return ["ok": false, "error": "AXSetValue failed (\(err.rawValue))"]

    case "ocr":
        return performOCR(
            appQuery: params["app"] as? String,
            windowTitle: params["windowTitle"] as? String,
            langSpec: params["lang"] as? String ?? "zh-Hans,en-US",
            levelStr: params["level"] as? String ?? "accurate",
            filterStr: params["filter"] as? String,
            savePath: params["savePath"] as? String
        )

    case "capture":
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
        guard let tpl = params["templatePath"] as? String, !tpl.isEmpty else {
            return ["ok": false, "error": "Missing templatePath"]
        }
        let threshold = params["threshold"] as? Double ?? 0.85
        return performFindImage(
            appQuery: params["app"] as? String,
            windowTitle: params["windowTitle"] as? String,
            templatePath: tpl,
            threshold: threshold
        )

    case "wait-for":
        let match = params["match"] as? String ?? ""
        guard !match.isEmpty else { return ["ok": false, "error": "Missing match"] }
        let appQuery = params["app"] as? String
        let mode = (params["mode"] as? String ?? "auto").lowercased()
        let condition = (params["condition"] as? String ?? "appear").lowercased()
        let timeoutMs = params["timeoutMs"] as? Int ?? 5000
        let intervalMs = max(80, params["intervalMs"] as? Int ?? 200)
        let deadline = CFAbsoluteTimeGetCurrent() + Double(timeoutMs) / 1000.0
        let tStart = CFAbsoluteTimeGetCurrent()
        var polls = 0

        while true {
            polls += 1
            var foundItem: [String: Any]? = nil
            var foundLayer = ""

            if (mode == "auto" || mode == "ax"), let q = appQuery, !q.isEmpty, let app = findRunningApp(query: q) {
                let axApp = AXUIElementCreateApplication(app.processIdentifier)
                var visited = 0
                if let elem = findAXElement(axApp, match: match, roleFilter: nil, depth: 0, maxDepth: 7, visited: &visited) {
                    var info: [String: Any] = ["title": axString(elem, kAXTitleAttribute) ?? "", "role": axString(elem, kAXRoleAttribute) ?? ""]
                    if let f = axFrame(elem) { info["cx"] = f["cx"]; info["cy"] = f["cy"]; info["frame"] = f }
                    foundItem = info
                    foundLayer = "L2_AX"
                }
            }
            if foundItem == nil && (mode == "auto" || mode == "ocr") {
                let ocr = performOCR(appQuery: appQuery, windowTitle: params["windowTitle"] as? String, langSpec: "zh-Hans,en-US", levelStr: "accurate", filterStr: match, savePath: nil)
                if let items = ocr["items"] as? [[String: Any]], let first = items.first {
                    foundItem = first
                    foundLayer = "L3_NPU_OCR"
                }
            }

            let elapsedMs = round((CFAbsoluteTimeGetCurrent() - tStart) * 10000) / 10
            if condition == "appear", let hit = foundItem {
                return ["ok": true, "condition": "appear", "layer": foundLayer, "polls": polls, "elapsedMs": elapsedMs, "matched": hit]
            }
            if condition == "disappear" && foundItem == nil {
                return ["ok": true, "condition": "disappear", "polls": polls, "elapsedMs": elapsedMs]
            }
            if CFAbsoluteTimeGetCurrent() >= deadline {
                return ["ok": false, "error": "Timeout waiting for '\(match)' to \(condition)", "polls": polls, "elapsedMs": elapsedMs]
            }
            usleep(UInt32(intervalMs * 1000))
        }

    case "click":
        guard let x = params["x"] as? Double, let y = params["y"] as? Double else {
            return ["ok": false, "error": "Missing x/y"]
        }
        let btn = params["button"] as? String ?? "left"
        let clicks = params["clicks"] as? Int ?? 1
        let mods = params["modifiers"] as? [String] ?? []
        let restore = params["restoreCursor"] as? Bool ?? false
        performClick(x: x, y: y, button: btn, clicks: clicks, modifiers: mods, restoreCursor: restore)
        return ["ok": true, "x": x, "y": y, "button": btn, "clicks": clicks, "restoreCursor": restore]

    case "drag":
        guard let x1 = params["x1"] as? Double, let y1 = params["y1"] as? Double,
              let x2 = params["x2"] as? Double, let y2 = params["y2"] as? Double else {
            return ["ok": false, "error": "Missing x1/y1/x2/y2"]
        }
        performDrag(x1: x1, y1: y1, x2: x2, y2: y2, steps: params["steps"] as? Int ?? 16, durationMs: params["durationMs"] as? Int ?? 240)
        return ["ok": true, "from": [x1, y1], "to": [x2, y2]]

    case "scroll":
        let dy = Int32(params["dy"] as? Int ?? -300)
        let dx = Int32(params["dx"] as? Int ?? 0)
        performScroll(x: params["x"] as? Double, y: params["y"] as? Double, dy: dy, dx: dx)
        return ["ok": true, "dy": Int(dy), "dx": Int(dx)]

    case "type":
        guard let text = params["text"] as? String else { return ["ok": false, "error": "Missing text"] }
        let enter = params["enter"] as? Bool ?? false
        let forcePaste = params["forcePaste"] as? Bool ?? false
        performTypeText(text, pressEnter: enter, forcePaste: forcePaste)
        return ["ok": true, "length": text.count, "enter": enter]

    case "hotkey":
        guard let keys = params["keys"] as? String else { return ["ok": false, "error": "Missing keys"] }
        let ok = performHotkey(keys)
        return ok ? ["ok": true, "keys": keys] : ["ok": false, "error": "Unknown hotkey: \(keys)"]

    default:
        return ["ok": false, "error": "Unknown command: \(cmd)"]
    }
}

// MARK: - Main Entrypoint: Serve Mode (Persistent NDJSON Worker) or One-Shot CLI
let args = Array(CommandLine.arguments.dropFirst())
guard let firstCmd = args.first else {
    emitLine(["ok": false, "error": "Usage: gyzh-mac-core serve | <cmd> [--json '{...}']"])
    exit(1)
}

if firstCmd == "serve" {
    warmupVisionAsync()
    emitLine(["ok": true, "ready": true, "version": "2.0.0", "pid": ProcessInfo.processInfo.processIdentifier])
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
    // One-shot compatibility mode: gyzh-mac-core <cmd> [--json '{"app":"..."}']
    var params: [String: Any] = [:]
    if let jIdx = args.firstIndex(of: "--json"), jIdx + 1 < args.count,
       let data = args[jIdx + 1].data(using: .utf8),
       let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
        params = parsed
    } else {
        // Basic flag parsing fallback
        var i = 1
        while i < args.count {
            let a = args[i]
            if a.hasPrefix("--") {
                let k = String(a.dropFirst(2))
                if i + 1 < args.count && !args[i + 1].hasPrefix("--") {
                    let v = args[i + 1]
                    if let d = Double(v), ["x", "y", "x1", "y1", "x2", "y2", "threshold"].contains(k) {
                        params[k] = d
                    } else if let n = Int(v), ["depth", "max", "maxValLen", "clicks", "dy", "dx", "steps", "durationMs", "timeoutMs", "intervalMs"].contains(k) {
                        params[k] = n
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
