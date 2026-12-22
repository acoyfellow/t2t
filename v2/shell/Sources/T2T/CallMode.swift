import Foundation

@MainActor
final class CallMode {
    private(set) var phase = "off"
    private(set) var ambientMode = "active"
    private(set) var ambientActiveUntil: Date?
    private(set) var startedAt: Date?
    private(set) var bargeInCount = 0
    private(set) var turnCount = 0
    private(set) var lastInterruptLatencyMs: Double?
    private(set) var lastLedger: HeardLedger?
    private(set) var resumedFromToken: String?
    var log: (String) -> Void = { _ in }
    var onChange: ([String: Any]) -> Void = { _ in }

    static func semanticEndpointSeconds(for text: String) -> Double {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return 0.70 }
        let lower = trimmed.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ",… "))
        let continuationWords: Set<String> = [
            "and", "but", "so", "um", "uh", "umm", "uhh", "like", "or",
            "because", "well", "if", "when", "that", "to", "the", "a", "an", "for", "with", "about",
        ]
        if let lastWord = lower.split(whereSeparator: { $0.isWhitespace }).last, continuationWords.contains(String(lastWord)) {
            return 1.60
        }
        if let lastChar = trimmed.last, ".?!".contains(lastChar), trimmed.split(whereSeparator: { $0.isWhitespace }).count >= 2 {
            return 0.35
        }
        return 0.70
    }

    func setAmbientMode(_ mode: String, dictation: Dictation, speaking: Bool) {
        guard ["standby", "active", "muted"].contains(mode) else { return }
        ambientMode = mode
        ambientActiveUntil = mode == "active" ? Date().addingTimeInterval(45) : nil
        log("ambient mode set to \(mode)")
        onChange(snapshot(dictation: dictation, speaking: speaking))
    }

    func filterAmbientUtterance(_ text: String, dictation: Dictation, speaking: Bool) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let lower = trimmed.lowercased()
        if lower.hasPrefix("t2t mute") || lower.hasPrefix("hey t2t mute") || lower.hasPrefix("blue mute") || lower.hasPrefix("hey blue mute") {
            setAmbientMode("muted", dictation: dictation, speaking: speaking)
            return nil
        }
        if lower.hasPrefix("t2t resume") || lower.hasPrefix("hey t2t resume") || lower.hasPrefix("t2t i'm back") || lower.hasPrefix("hey blue resume") {
            setAmbientMode("active", dictation: dictation, speaking: speaking)
            return nil
        }
        let now = Date()
        let effectiveMode: String
        if ambientMode == "active", let until = ambientActiveUntil, now > until {
            effectiveMode = "standby"
            ambientMode = "standby"
        } else {
            effectiveMode = ambientMode
        }
        if effectiveMode == "muted" { return nil }
        let prefixes = ["hey t2t,", "hey t2t ", "t2t,", "t2t ", "hey blue,", "hey blue ", "blue,", "blue "]
        if let prefix = prefixes.first(where: { lower.hasPrefix($0) }) {
            ambientMode = "active"
            ambientActiveUntil = now.addingTimeInterval(45)
            let stripped = String(trimmed.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
            return stripped.isEmpty ? nil : stripped
        }
        if effectiveMode == "active" {
            ambientActiveUntil = now.addingTimeInterval(45)
            return trimmed
        }
        return nil
    }

    var active: Bool { phase != "off" }
    var muted: Bool { phase == "muted" }

    private func transition(_ event: String) {
        if let next = FSM.callNext(phase, event) {
            phase = next
        } else {
            log("illegal call transition \(phase)+\(event)")
        }
    }

    func start(dictation: Dictation) throws {
        if !active {
            startedAt = Date()
            transition("START")
        } else if muted {
            transition("UNMUTE")
        }
        try dictation.startContinuous()
        log("call mode started (phase=\(phase))")
        onChange(snapshot(dictation: dictation, speaking: false))
    }

    func stop(dictation: Dictation, speaker: Speaker) {
        guard active else { return }
        _ = speaker.stop(reason: "call-stop")
        dictation.stopContinuous()
        transition("STOP")
        startedAt = nil
        log("call mode stopped")
        onChange(snapshot(dictation: dictation, speaking: false))
    }

    func setMuted(_ shouldMute: Bool, dictation: Dictation, speaker: Speaker) throws {
        guard active else { return }
        if shouldMute && !muted {
            _ = speaker.stop(reason: "mute")
            dictation.stopContinuous()
            transition("MUTE")
            log("call mode muted (mic stopped)")
        } else if !shouldMute && muted {
            transition("UNMUTE")
            try dictation.startContinuous()
            log("call mode unmuted (mic resumed)")
        }
        onChange(snapshot(dictation: dictation, speaking: speaker.speaking))
    }

    @discardableResult
    func bargeIn(speaker: Speaker, dictation: Dictation, reason: String = "barge-in") -> HeardLedger? {
        let ledger = speaker.stop(reason: reason)
        if let ledger {
            bargeInCount += 1
            lastInterruptLatencyMs = ledger.interruptLatencyMs
            lastLedger = ledger
        }
        if phase == "speaking" || phase == "thinking" {
            transition("BARGE_IN")
        }
        onChange(snapshot(dictation: dictation, speaking: false))
        return ledger
    }

    func markUtterance(dictation: Dictation, speaking: Bool) {
        turnCount += 1
        if phase == "listening" { transition("UTTERANCE") }
        onChange(snapshot(dictation: dictation, speaking: speaking))
    }

    func markSpeaking(dictation: Dictation) {
        if phase == "listening" || phase == "thinking" { transition("SPEAK") }
        onChange(snapshot(dictation: dictation, speaking: true))
    }

    func markFinishedSpeaking(ledger: HeardLedger?, dictation: Dictation) {
        if let ledger { lastLedger = ledger }
        if phase == "speaking" || phase == "thinking" { transition("DONE") }
        onChange(snapshot(dictation: dictation, speaking: false))
    }

    func recordLedger(_ ledger: HeardLedger, dictation: Dictation, speaking: Bool) {
        lastLedger = ledger
        if ledger.interrupted { lastInterruptLatencyMs = ledger.interruptLatencyMs }
        onChange(snapshot(dictation: dictation, speaking: speaking))
    }

    func markResumed(token: String) {
        resumedFromToken = token
    }

    func snapshot(dictation: Dictation, speaking: Bool) -> [String: Any] {
        var result: [String: Any] = [
            "active": active,
            "phase": phase,
            "ambientMode": ambientMode,
            "muted": muted,
            "micActive": dictation.isCapturing,
            "speaking": speaking,
            "bargeInCount": bargeInCount,
            "turnCount": turnCount,
        ]
        if let startedAt {
            result["elapsedSeconds"] = Int(Date().timeIntervalSince(startedAt))
        }
        if let lastInterruptLatencyMs {
            result["lastInterruptLatencyMs"] = lastInterruptLatencyMs
        }
        if let lastLedger {
            result["heardLedger"] = lastLedger.toDict()
        }
        if let resumedFromToken {
            result["resumedFromToken"] = resumedFromToken
        }
        return result
    }
}
