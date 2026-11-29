// mcomp-mark: marks a macOS VM as virtual. A menu-bar item reading "VIRTUAL COMPUTER", and a desktop
// picture saying so on every screen, set at login and whenever screens change. No network, no prompts.
import AppKit

let label = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "VIRTUAL COMPUTER"
let sub = CommandLine.arguments.count > 2 ? CommandLine.arguments[2] : ""
let picDir = (NSHomeDirectory() as NSString).appendingPathComponent("Library/Application Support/mcomp-mark")
// The picture's name carries its words (a copy of a VM gets its own name in them): macOS's wallpaper keeps what it drew
// for a file it has seen, so new words need a new file. FNV-1a, not Hasher (that one changes every run).
let words = { () -> String in
    var h: UInt64 = 0xcbf29ce484222325
    for b in "\(label)\n\(sub)".utf8 { h ^= UInt64(b); h = h &* 0x100000001b3 }
    return String(format: "%016llx", h)
}()

func picture(for screen: NSScreen) -> URL? {
    let size = screen.frame.size, scale = screen.backingScaleFactor
    let w = Int(size.width * scale), h = Int(size.height * scale)
    guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: w, pixelsHigh: h, bitsPerSample: 8,
                                     samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                                     bytesPerRow: 0, bitsPerPixel: 0) else { return nil }
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let r = NSRect(x: 0, y: 0, width: w, height: h)
    NSGradient(starting: NSColor(calibratedRed: 0.10, green: 0.12, blue: 0.16, alpha: 1),
               ending: NSColor(calibratedRed: 0.20, green: 0.10, blue: 0.10, alpha: 1))?.draw(in: r, angle: 90)
    // diagonal stripes so a crop of the desktop still reads as "not a real Mac"
    NSColor(calibratedWhite: 1, alpha: 0.04).setFill()
    var x = -CGFloat(h)
    while x < CGFloat(w) { let p = NSBezierPath(); p.move(to: NSPoint(x: x, y: 0)); p.line(to: NSPoint(x: x + 40 * scale, y: 0))
        p.line(to: NSPoint(x: x + 40 * scale + CGFloat(h), y: CGFloat(h))); p.line(to: NSPoint(x: x + CGFloat(h), y: CGFloat(h))); p.close(); p.fill()
        x += 160 * scale }
    let big = [NSAttributedString.Key.font: NSFont.systemFont(ofSize: 96 * scale, weight: .heavy),
               .foregroundColor: NSColor(calibratedRed: 1, green: 0.78, blue: 0.2, alpha: 0.95)]
    let small = [NSAttributedString.Key.font: NSFont.monospacedSystemFont(ofSize: 28 * scale, weight: .medium),
                 .foregroundColor: NSColor(calibratedWhite: 1, alpha: 0.8)]
    let t1 = NSAttributedString(string: label, attributes: big), s1 = t1.size()
    t1.draw(at: NSPoint(x: (CGFloat(w) - s1.width) / 2, y: CGFloat(h) / 2))
    if !sub.isEmpty {
        let t2 = NSAttributedString(string: sub, attributes: small), s2 = t2.size()
        t2.draw(at: NSPoint(x: (CGFloat(w) - s2.width) / 2, y: CGFloat(h) / 2 - s2.height - 24 * scale))
    }
    NSGraphicsContext.restoreGraphicsState()
    try? FileManager.default.createDirectory(atPath: picDir, withIntermediateDirectories: true)
    let name = "desktop-\(w)x\(h)-\(words).png"
    let url = URL(fileURLWithPath: (picDir as NSString).appendingPathComponent(name))
    guard let png = rep.representation(using: .png, properties: [:]) else { return nil }
    do { try png.write(to: url) } catch { return nil }
    // Older pictures of this size (other words, or the unnamed one of earlier builds): plain files of ours, one level.
    for f in (try? FileManager.default.contentsOfDirectory(atPath: picDir)) ?? []
    where f != name && f.hasPrefix("desktop-\(w)x\(h)") && f.hasSuffix(".png") {
        try? FileManager.default.removeItem(atPath: (picDir as NSString).appendingPathComponent(f))
    }
    return url
}

func setPictures() {
    for screen in NSScreen.screens {
        guard let url = picture(for: screen) else { continue }
        do { try NSWorkspace.shared.setDesktopImageURL(url, for: screen, options: [.imageScaling: NSImageScaling.scaleAxesIndependently.rawValue]) }
        catch { FileHandle.standardError.write("mcomp-mark: \(error)\n".data(using: .utf8)!) }
    }
}

final class Delegate: NSObject, NSApplicationDelegate {
    var item: NSStatusItem?
    func applicationDidFinishLaunching(_ n: Notification) {
        let it = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        it.button?.attributedTitle = NSAttributedString(string: " \(label) ", attributes: [
            .font: NSFont.systemFont(ofSize: 12, weight: .bold),
            .foregroundColor: NSColor.systemOrange])
        it.button?.toolTip = sub.isEmpty ? label : "\(label): \(sub)"
        item = it
        setPictures()
        NotificationCenter.default.addObserver(forName: NSApplication.didChangeScreenParametersNotification, object: nil, queue: .main) { _ in setPictures() }
    }
}
let app = NSApplication.shared
let d = Delegate()
app.delegate = d
app.setActivationPolicy(.accessory)
app.run()
