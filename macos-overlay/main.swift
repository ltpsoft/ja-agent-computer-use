import Cocoa
import QuartzCore

// Transparent, click-through, non-focus-stealing macOS overlay for ja-agent-computer-use.
// Reads newline-delimited JSON commands from stdin and renders an animated colored agent
// cursor, client tag pill, click ripple, and optional a11y bounding-box highlight.

struct OverlayCmd: Decodable {
    let cmd: String
    let x: Double?
    let y: Double?
    let w: Double?
    let h: Double?
    let client: String?
    let label: String?
    let text: String?
}

func colorForClient(_ client: String) -> NSColor {
    switch client.lowercased() {
    case "antigravity", "agy":
        return NSColor(red: 0.486, green: 0.227, blue: 0.929, alpha: 1.0) // #7c3aed Purple
    case "claude-code", "claude":
        return NSColor(red: 0.851, green: 0.467, blue: 0.024, alpha: 1.0) // #d97706 Orange
    case "opencode":
        return NSColor(red: 0.145, green: 0.388, blue: 0.922, alpha: 1.0) // #2563eb Blue
    case "cursor":
        return NSColor(red: 0.031, green: 0.569, blue: 0.698, alpha: 1.0) // #0891b2 Cyan
    case "codex":
        return NSColor(red: 0.020, green: 0.588, blue: 0.412, alpha: 1.0) // #059669 Green
    default:
        return NSColor(red: 0.486, green: 0.227, blue: 0.929, alpha: 1.0)
    }
}

func shortClientName(_ client: String) -> String {
    switch client.lowercased() {
    case "antigravity", "agy": return "AGY"
    case "claude-code", "claude": return "Claude"
    case "opencode": return "OpenCode"
    case "cursor": return "Cursor"
    case "codex": return "Codex"
    default: return client.isEmpty ? "Agent" : client
    }
}

final class OverlayView: NSView {
    private let cursorContainer = CALayer()
    private let arrowLayer = CAShapeLayer()
    private let pillLayer = CALayer()
    private let pillText = CATextLayer()
    private let highlightLayer = CAShapeLayer()
    private let hudLayer = CALayer()
    private let hudText = CATextLayer()
    private let originOffset: CGPoint
    private let mainScreenWidth: CGFloat
    private var fadeTimer: Timer?
    private var initialized = false

    override var isFlipped: Bool { true }

    init(frame frameRect: NSRect, originOffset: CGPoint, mainScreenWidth: CGFloat) {
        self.originOffset = originOffset
        self.mainScreenWidth = mainScreenWidth
        super.init(frame: frameRect)
        wantsLayer = true
        layer?.backgroundColor = NSColor.clear.cgColor
        setupLayers()
    }

    required init?(coder: NSCoder) { fatalError() }

    private func setupLayers() {
        guard let root = layer else { return }
        let scale = NSScreen.main?.backingScaleFactor ?? 2.0

        // Highlight box for a11y elements
        highlightLayer.fillColor = NSColor(red: 0.545, green: 0.361, blue: 0.965, alpha: 0.16).cgColor
        highlightLayer.strokeColor = NSColor(red: 0.655, green: 0.545, blue: 0.980, alpha: 0.95).cgColor
        highlightLayer.lineWidth = 2.0
        highlightLayer.opacity = 0.0
        root.addSublayer(highlightLayer)

        // Vector pointer arrow (24x24)
        let path = CGMutablePath()
        path.move(to: CGPoint(x: 2, y: 2))
        path.addLine(to: CGPoint(x: 19, y: 11.2))
        path.addLine(to: CGPoint(x: 11.4, y: 13.1))
        path.addLine(to: CGPoint(x: 8.2, y: 20.8))
        path.closeSubpath()

        arrowLayer.path = path
        arrowLayer.fillColor = colorForClient("antigravity").cgColor
        arrowLayer.strokeColor = NSColor.white.cgColor
        arrowLayer.lineWidth = 1.8
        arrowLayer.lineJoin = .round
        arrowLayer.shadowColor = NSColor.black.cgColor
        arrowLayer.shadowOpacity = 0.45
        arrowLayer.shadowRadius = 4.0
        arrowLayer.shadowOffset = CGSize(width: 0, height: 2)

        // Client badge pill
        pillLayer.backgroundColor = colorForClient("antigravity").cgColor
        pillLayer.cornerRadius = 10
        pillLayer.shadowColor = NSColor.black.cgColor
        pillLayer.shadowOpacity = 0.35
        pillLayer.shadowRadius = 4
        pillLayer.shadowOffset = CGSize(width: 0, height: 2)

        pillText.font = NSFont.systemFont(ofSize: 11, weight: .bold)
        pillText.fontSize = 11
        pillText.foregroundColor = NSColor.white.cgColor
        pillText.alignmentMode = .center
        pillText.contentsScale = scale
        pillText.string = "AGY"
        pillLayer.addSublayer(pillText)

        cursorContainer.opacity = 0.0
        cursorContainer.addSublayer(arrowLayer)
        cursorContainer.addSublayer(pillLayer)
        root.addSublayer(cursorContainer)

        // Live Skydive-style floating status HUD pill at top-center of main display
        hudLayer.backgroundColor = NSColor(red: 0.05, green: 0.05, blue: 0.10, alpha: 0.88).cgColor
        hudLayer.borderColor = colorForClient("antigravity").withAlphaComponent(0.75).cgColor
        hudLayer.borderWidth = 1.2
        hudLayer.cornerRadius = 14
        hudLayer.shadowColor = NSColor.black.cgColor
        hudLayer.shadowOpacity = 0.45
        hudLayer.shadowRadius = 8
        hudLayer.shadowOffset = CGSize(width: 0, height: 3)
        hudLayer.opacity = 0.0

        hudText.font = NSFont.systemFont(ofSize: 12, weight: .semibold)
        hudText.fontSize = 12
        hudText.foregroundColor = NSColor(red: 0.96, green: 0.95, blue: 1.0, alpha: 1.0).cgColor
        hudText.alignmentMode = .center
        hudText.contentsScale = scale
        hudLayer.addSublayer(hudText)
        root.addSublayer(hudLayer)
    }

    private func updateBadge(client: String, label: String?) {
        let color = colorForClient(client)
        let text = (label?.isEmpty == false) ? label! : shortClientName(client)
        arrowLayer.fillColor = color.cgColor
        pillLayer.backgroundColor = color.cgColor
        pillText.string = text

        let attrs: [NSAttributedString.Key: Any] = [.font: NSFont.systemFont(ofSize: 11, weight: .bold)]
        let size = (text as NSString).size(withAttributes: attrs)
        let w = ceil(size.width) + 14
        let h: CGFloat = 20
        pillLayer.frame = CGRect(x: 15, y: 15, width: w, height: h)
        pillText.frame = CGRect(x: 0, y: 3, width: w, height: h - 4)
    }

    private func resetFadeTimer() {
        fadeTimer?.invalidate()
        fadeTimer = Timer.scheduledTimer(withTimeInterval: 10.0, repeats: false) { [weak self] _ in
            guard let self = self else { return }
            CATransaction.begin()
            CATransaction.setAnimationDuration(0.35)
            self.cursorContainer.opacity = 0.0
            self.highlightLayer.opacity = 0.0
            self.hudLayer.opacity = 0.0
            CATransaction.commit()
        }
    }

    private func toLocal(_ x: Double, _ y: Double) -> CGPoint {
        CGPoint(x: CGFloat(x) - originOffset.x, y: CGFloat(y) - originOffset.y)
    }

    func handle(_ cmd: OverlayCmd) {
        let client = cmd.client ?? "antigravity"
        if cmd.cmd == "hide" {
            CATransaction.begin()
            CATransaction.setAnimationDuration(0.2)
            cursorContainer.opacity = 0.0
            highlightLayer.opacity = 0.0
            hudLayer.opacity = 0.0
            CATransaction.commit()
            return
        }

        if cmd.cmd == "status" {
            let text = cmd.text ?? ""
            if text.isEmpty {
                CATransaction.begin()
                CATransaction.setAnimationDuration(0.2)
                hudLayer.opacity = 0.0
                CATransaction.commit()
                return
            }
            let color = colorForClient(client)
            hudLayer.borderColor = color.withAlphaComponent(0.8).cgColor
            hudText.string = text
            let attrs: [NSAttributedString.Key: Any] = [.font: NSFont.systemFont(ofSize: 12, weight: .semibold)]
            let sz = (text as NSString).size(withAttributes: attrs)
            let w = ceil(sz.width) + 28
            let h: CGFloat = 28
            let hx = (-originOffset.x) + (mainScreenWidth - w) / 2.0
            let hy = (-originOffset.y) + 38.0
            CATransaction.begin()
            CATransaction.setDisableActions(true)
            hudLayer.frame = CGRect(x: hx, y: hy, width: w, height: h)
            hudText.frame = CGRect(x: 0, y: 6, width: w, height: h - 8)
            CATransaction.commit()
            CATransaction.begin()
            CATransaction.setAnimationDuration(0.15)
            hudLayer.opacity = 1.0
            CATransaction.commit()
            resetFadeTimer()
            return
        }

        if cmd.cmd == "highlight", let x = cmd.x, let y = cmd.y, let w = cmd.w, let h = cmd.h {
            let color = colorForClient(client)
            highlightLayer.strokeColor = color.cgColor
            highlightLayer.fillColor = color.withAlphaComponent(0.16).cgColor
            let pt = toLocal(x, y)
            let rect = CGRect(x: pt.x, y: pt.y, width: max(w, 4), height: max(h, 4))
            highlightLayer.path = CGPath(roundedRect: rect, cornerWidth: 5, cornerHeight: 5, transform: nil)
            CATransaction.begin()
            CATransaction.setAnimationDuration(0.12)
            highlightLayer.opacity = 1.0
            CATransaction.commit()
            resetFadeTimer()
            return
        }

        guard let x = cmd.x, let y = cmd.y else { return }
        let pt = toLocal(x, y)
        updateBadge(client: client, label: cmd.label)

        CATransaction.begin()
        if !initialized {
            CATransaction.setDisableActions(true)
            cursorContainer.position = pt
            cursorContainer.opacity = 1.0
            initialized = true
        } else {
            CATransaction.setAnimationDuration(0.14)
            CATransaction.setAnimationTimingFunction(CAMediaTimingFunction(name: .easeOut))
            cursorContainer.position = pt
            cursorContainer.opacity = 1.0
        }
        CATransaction.commit()

        if cmd.cmd == "click" {
            spawnRipple(at: pt, color: colorForClient(client))
        }
        resetFadeTimer()
    }

    private func spawnRipple(at pt: CGPoint, color: NSColor) {
        guard let root = layer else { return }
        let ripple = CAShapeLayer()
        let r: CGFloat = 18
        ripple.path = CGPath(ellipseIn: CGRect(x: -r, y: -r, width: r * 2, height: r * 2), transform: nil)
        ripple.position = pt
        ripple.fillColor = color.withAlphaComponent(0.24).cgColor
        ripple.strokeColor = color.cgColor
        ripple.lineWidth = 2.5
        root.addSublayer(ripple)

        let scaleAnim = CABasicAnimation(keyPath: "transform.scale")
        scaleAnim.fromValue = 0.25
        scaleAnim.toValue = 1.85

        let opacityAnim = CABasicAnimation(keyPath: "opacity")
        opacityAnim.fromValue = 1.0
        opacityAnim.toValue = 0.0

        let group = CAAnimationGroup()
        group.animations = [scaleAnim, opacityAnim]
        group.duration = 0.52
        group.timingFunction = CAMediaTimingFunction(name: .easeOut)
        group.fillMode = .forwards
        group.isRemovedOnCompletion = false

        CATransaction.begin()
        CATransaction.setCompletionBlock {
            ripple.removeFromSuperlayer()
        }
        ripple.add(group, forKey: "ripple")
        CATransaction.commit()
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var window: NSWindow?
    private var overlayView: OverlayView?

    func applicationDidFinishLaunching(_ notification: Notification) {
        let screens = NSScreen.screens
        guard let mainScreen = NSScreen.main ?? screens.first else { exit(0) }
        // Span all connected monitors using the union frame in AppKit coordinates
        var unionFrame = mainScreen.frame
        for s in screens {
            unionFrame = unionFrame.union(s.frame)
        }
        // Convert AppKit union origin to CG global top-left coordinates (main screen top-left is (0,0))
        let mainTop = mainScreen.frame.origin.y + mainScreen.frame.size.height
        let cgOriginX = unionFrame.origin.x - mainScreen.frame.origin.x
        let cgOriginY = mainTop - (unionFrame.origin.y + unionFrame.size.height)

        let win = NSWindow(
            contentRect: unionFrame,
            styleMask: .borderless,
            backing: .buffered,
            defer: false
        )
        win.isOpaque = false
        win.backgroundColor = .clear
        win.ignoresMouseEvents = true
        win.hasShadow = false
        win.level = .screenSaver
        win.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]

        let view = OverlayView(
            frame: NSRect(origin: .zero, size: unionFrame.size),
            originOffset: CGPoint(x: cgOriginX, y: cgOriginY),
            mainScreenWidth: mainScreen.frame.size.width
        )
        win.contentView = view
        win.orderFrontRegardless()

        self.window = win
        self.overlayView = view

        // Read newline-delimited JSON commands on background thread; exit cleanly on EOF
        DispatchQueue.global(qos: .userInteractive).async {
            let decoder = JSONDecoder()
            while let line = readLine(strippingNewline: true) {
                guard let data = line.data(using: .utf8),
                      let cmd = try? decoder.decode(OverlayCmd.self, from: data) else {
                    continue
                }
                DispatchQueue.main.async {
                    self.overlayView?.handle(cmd)
                }
            }
            DispatchQueue.main.async {
                NSApp.terminate(nil)
            }
        }
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
