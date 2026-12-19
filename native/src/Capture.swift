import Foundation
import AppKit
import CoreGraphics
import ScreenCaptureKit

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
                    let wtl = wt.lowercased()
                    let exact = candidates.filter { ($0.title ?? "").lowercased() == wtl }
                    if !exact.isEmpty {
                        candidates = exact
                    } else {
                        let filtered = candidates.filter { ($0.title ?? "").lowercased().contains(wtl) }
                        if !filtered.isEmpty { candidates = filtered }
                    }
                }
                // Prefer on-screen visible windows over hidden/off-screen helper windows (e.g. WeChat 4.x)
                candidates.sort {
                    if $0.isOnScreen != $1.isOnScreen { return $0.isOnScreen && !$1.isOnScreen }
                    return ($0.frame.width * $0.frame.height) > ($1.frame.width * $1.frame.height)
                }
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
                let rect = CGRect(x: Double(display.frame.origin.x), y: Double(display.frame.origin.y), width: Double(display.width), height: Double(display.height))
                out = CaptureResult(image: img, bounds: rect, method: "ScreenCaptureKit")
            }
        } catch {
            logDiag("SCK capture error: \(error.localizedDescription)")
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
