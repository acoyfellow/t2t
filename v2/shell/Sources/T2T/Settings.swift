import AppKit
import WebKit

private final class BackgroundSettingsPanel: NSPanel {
    override var canBecomeMain: Bool { false }
}

@MainActor
final class SettingsWindow: NSObject, NSWindowDelegate {
    private var window: NSPanel?
    private let bridge: Bridge

    init(bridge: Bridge) {
        self.bridge = bridge
    }

    func show(_ url: URL, reload: Bool = false) {
        if let window {
            if reload, let webView = window.contentView as? WKWebView { webView.load(URLRequest(url: url)) }
            window.orderFrontRegardless()
            return
        }
        let controller = WKUserContentController()
        controller.add(bridge, name: "t2t")
        let configuration = WKWebViewConfiguration()
        configuration.userContentController = controller
        configuration.websiteDataStore = .default()
        let webView = WKWebView(frame: .zero, configuration: configuration)
        if #available(macOS 13.3, *) { webView.isInspectable = true }
        let window = BackgroundSettingsPanel(
            contentRect: NSRect(x: 0, y: 0, width: 900, height: 640),
            styleMask: [.titled, .closable, .resizable, .miniaturizable, .nonactivatingPanel],
            backing: .buffered, defer: false
        )
        window.becomesKeyOnlyIfNeeded = true
        window.hidesOnDeactivate = false
        window.title = "t2t"
        window.contentView = webView
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()
        webView.load(URLRequest(url: url))
        bridge.settings = webView
        self.window = window
        window.orderFrontRegardless()
    }

    func windowWillClose(_ notification: Notification) {
        window = nil
        bridge.settings = nil
    }
}
