import Foundation
import AppKit
import CoreGraphics
import Vision
import Accelerate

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

// MARK: - Accelerate vDSP Pyramid NCC Template Matching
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
                    if s > bestScore { bestScore = s; bestX = x; bestY = y }
                }
            }
        }
    } else {
        for y in stride(from: 0, through: maxFY, by: 2) {
            for x in stride(from: 0, through: maxFX, by: 2) {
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
