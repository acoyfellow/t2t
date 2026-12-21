import AppKit
import ApplicationServices

@MainActor
enum Paste {
    private static var generation: UInt64 = 0
    private static var originalClipboard: String?

    static func trusted(prompt: Bool) -> Bool {
        let options = ["AXTrustedCheckOptionPrompt": prompt] as CFDictionary
        return AXIsProcessTrustedWithOptions(options)
    }

    static func type(_ text: String) {
        guard !text.isEmpty else { return }
        let board = NSPasteboard.general
        if originalClipboard == nil {
            originalClipboard = board.string(forType: .string)
        }
        generation &+= 1
        let currentGen = generation
        board.clearContents()
        board.setString(text, forType: .string)
        let expectedChangeCount = board.changeCount
        let source = CGEventSource(stateID: .combinedSessionState)
        let down = CGEvent(keyboardEventSource: source, virtualKey: 9, keyDown: true)
        let up = CGEvent(keyboardEventSource: source, virtualKey: 9, keyDown: false)
        down?.flags = .maskCommand
        up?.flags = .maskCommand
        down?.post(tap: .cghidEventTap)
        up?.post(tap: .cghidEventTap)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.45) {
            guard generation == currentGen else { return }
            let saved = originalClipboard
            originalClipboard = nil
            guard board.changeCount == expectedChangeCount, let saved else { return }
            board.clearContents()
            board.setString(saved, forType: .string)
        }
    }
}
