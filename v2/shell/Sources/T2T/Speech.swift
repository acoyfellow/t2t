import AVFoundation
import Foundation

struct HeardLedger {
    let turnId: String
    let generated: String
    let heard: String
    let interrupted: Bool
    let interruptLatencyMs: Double
    let reason: String
    let ttsEngine: String
    let playedRatio: Double

    func toDict() -> [String: Any] {
        [
            "turnId": turnId,
            "generated": generated,
            "heard": heard,
            "interrupted": interrupted,
            "interruptLatencyMs": interruptLatencyMs,
            "reason": reason,
            "ttsEngine": ttsEngine,
            "playedRatio": playedRatio,
        ]
    }
}

private final class PlayerDelegate: NSObject, AVAudioPlayerDelegate, @unchecked Sendable {
    var onFinish: () -> Void
    init(onFinish: @escaping () -> Void) { self.onFinish = onFinish }
    func audioPlayerDidFinishPlaying(_ player: AVAudioPlayer, successfully flag: Bool) { onFinish() }
    func audioPlayerDecodeErrorDidOccur(_ player: AVAudioPlayer, error: Error?) { onFinish() }
}

@MainActor
final class Speaker {
    private var process: Process?
    private var audioPlayer: AVAudioPlayer?
    private var playerDelegate: PlayerDelegate?
    private var fetchTask: Task<Void, Never>?
    private var generation = 0
    private var queue: [String] = []
    private var currentTurnId = "none"
    private var queuedSentences: [String] = []
    private var completedSentences: [String] = []
    private var activeSentence: String?
    private var activeStartedAt: Date?
    private var activeEngine = "say"
    private(set) var lastLedger: HeardLedger?
    var ttsBaseURL: URL?
    var apiKey: String?
    var onStart: () -> Void = {}
    var onFinish: () -> Void = {}
    var onInterrupt: (HeardLedger) -> Void = { _ in }
    var onTurnSpoken: (HeardLedger) -> Void = { _ in }
    var log: (String) -> Void = { _ in }
    var voice: String? = UserDefaults.standard.string(forKey: "voice")
    var ttsEngine: String {
        get { UserDefaults.standard.string(forKey: "ttsEngine") ?? "@cf/deepgram/aura-2-en" }
        set { UserDefaults.standard.set(newValue, forKey: "ttsEngine") }
    }
    var ttsSpeaker: String {
        get { UserDefaults.standard.string(forKey: "ttsSpeaker") ?? "luna" }
        set { UserDefaults.standard.set(newValue, forKey: "ttsSpeaker") }
    }
    var enabled: Bool {
        get { UserDefaults.standard.object(forKey: "speak") as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: "speak") }
    }

    /// "say" / "local/macos-say" render on the Mac; every other id is a Worker voice model (shared/voices.ts).
    static func isLocalEngine(_ engine: String) -> Bool { engine == "say" || engine.hasPrefix("local/") }

    var speaking: Bool { process != nil || audioPlayer != nil || fetchTask != nil || !queue.isEmpty }
    var audioPlaying: Bool { (audioPlayer?.isPlaying == true) || (process?.isRunning == true) }

    func beginTurn(_ turnId: String) {
        if currentTurnId != turnId {
            currentTurnId = turnId
            queuedSentences = []
            completedSentences = []
            activeSentence = nil
            activeStartedAt = nil
        }
    }

    func speak(_ text: String, turnId: String? = nil) {
        _ = stop(reason: "replace")
        if let turnId { beginTurn(turnId) }
        enqueue(text, turnId: turnId)
    }

    func enqueue(_ text: String, turnId: String? = nil) {
        let sentence = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard enabled, !sentence.isEmpty else { return }
        if let turnId, !turnId.isEmpty { beginTurn(turnId) }
        let wasIdle = !speaking
        queuedSentences.append(sentence)
        queue.append(sentence)
        if wasIdle { onStart() }
        if process == nil && audioPlayer == nil && fetchTask == nil { next() }
    }

    private func next() {
        guard !queue.isEmpty else {
            let generated = queuedSentences.joined(separator: " ")
            let heard = completedSentences.joined(separator: " ")
            if !generated.isEmpty {
                let ledger = HeardLedger(
                    turnId: currentTurnId,
                    generated: generated,
                    heard: heard,
                    interrupted: false,
                    interruptLatencyMs: 0,
                    reason: "completed",
                    ttsEngine: activeEngine,
                    playedRatio: 1.0
                )
                lastLedger = ledger
                onTurnSpoken(ledger)
            }
            activeSentence = nil
            activeStartedAt = nil
            onFinish()
            return
        }
        let sentence = queue.removeFirst()
        if !Speaker.isLocalEngine(ttsEngine), let base = ttsBaseURL, let key = apiKey, !key.isEmpty {
            speakAura(sentence, base: base, key: key)
        } else {
            speakSystem(sentence)
        }
    }

    private func speakAura(_ sentence: String, base: URL, key: String) {
        let gen = generation
        let speakerName = ttsSpeaker
        let modelId = ttsEngine
        activeSentence = sentence
        activeStartedAt = nil
        activeEngine = modelId
        let endpoint = base.appendingPathComponent("agent").appendingPathComponent("tts")
        fetchTask = Task { [weak self] in
            let result = await fetchAuraAudio(url: endpoint, key: key, text: sentence, speaker: speakerName, model: modelId)
            await MainActor.run {
                guard let self, self.generation == gen else { return }
                self.fetchTask = nil
                guard let data = result.data, !data.isEmpty else {
                    self.log("aura-2 fallback to say (\(result.detail))")
                    self.speakSystem(sentence)
                    return
                }
                do {
                    let player = try AVAudioPlayer(data: data)
                    let delegate = PlayerDelegate { [weak self] in
                        DispatchQueue.main.async {
                            MainActor.assumeIsolated {
                                guard let self, self.generation == gen, self.audioPlayer === player else { return }
                                self.audioPlayer = nil
                                self.playerDelegate = nil
                                if let finished = self.activeSentence {
                                    self.completedSentences.append(finished)
                                }
                                self.activeSentence = nil
                                self.activeStartedAt = nil
                                self.next()
                            }
                        }
                    }
                    player.delegate = delegate
                    player.prepareToPlay()
                    self.audioPlayer = player
                    self.playerDelegate = delegate
                    self.activeStartedAt = Date()
                    self.activeEngine = "aura-2"
                    player.play()
                    self.log("aura-2 (\(speakerName)): \(sentence.prefix(80))")
                } catch {
                    self.log("aura-2 player error: \(error); fallback to say")
                    self.speakSystem(sentence)
                }
            }
        }
    }

    private func speakSystem(_ sentence: String) {
        let gen = generation
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/say")
        process.arguments = (voice.map { ["-v", $0] } ?? []) + [sentence]
        process.terminationHandler = { [weak self] finished in
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    guard let self, self.generation == gen, self.process === finished else { return }
                    self.process = nil
                    if let finishedSentence = self.activeSentence {
                        self.completedSentences.append(finishedSentence)
                    }
                    self.activeSentence = nil
                    self.activeStartedAt = nil
                    self.next()
                }
            }
        }
        do {
            try process.run()
            self.process = process
            self.activeSentence = sentence
            self.activeStartedAt = Date()
            self.activeEngine = "say"
            log("say: \(sentence.prefix(80))")
        } catch {
            self.process = nil
            self.activeSentence = nil
            self.activeStartedAt = nil
            next()
        }
    }

    @discardableResult
    func stop(reason: String = "manual") -> HeardLedger? {
        let wasSpeaking = speaking
        let startTime = CFAbsoluteTimeGetCurrent()
        let generated = queuedSentences.joined(separator: " ")
        let (heard, ratio) = buildHeardTextAndRatio()
        let activeTurn = currentTurnId
        let engineUsed = activeEngine

        generation += 1
        fetchTask?.cancel()
        fetchTask = nil
        queue.removeAll()
        if let player = audioPlayer {
            self.audioPlayer = nil
            self.playerDelegate = nil
            player.stop()
        }
        if let process {
            self.process = nil
            if process.isRunning {
                kill(process.processIdentifier, SIGKILL)
            }
        }
        activeSentence = nil
        activeStartedAt = nil
        queuedSentences = []
        completedSentences = []

        let latencyMs = (CFAbsoluteTimeGetCurrent() - startTime) * 1000.0
        guard wasSpeaking else { return nil }
        let ledger = HeardLedger(
            turnId: activeTurn,
            generated: generated,
            heard: heard,
            interrupted: true,
            interruptLatencyMs: (latencyMs * 100).rounded() / 100,
            reason: reason,
            ttsEngine: engineUsed,
            playedRatio: (ratio * 1000).rounded() / 1000
        )
        lastLedger = ledger
        log("speech interrupted (\(reason)/\(engineUsed)) in \(String(format: "%.2f", latencyMs))ms ratio=\(String(format: "%.2f", ratio)) heard=\(heard.count)/\(generated.count) chars")
        onInterrupt(ledger)
        onFinish()
        return ledger
    }

    private func buildHeardTextAndRatio() -> (String, Double) {
        var parts = completedSentences
        var ratio = completedSentences.isEmpty ? 0.0 : 1.0
        if let active = activeSentence {
            let words = active.split(whereSeparator: { $0.isWhitespace })
            if let player = audioPlayer, player.duration > 0 {
                ratio = min(1.0, max(0.0, player.currentTime / player.duration))
                let spokenCount = min(words.count, max(0, Int(floor(Double(words.count) * ratio))))
                if spokenCount > 0 {
                    parts.append(words.prefix(spokenCount).joined(separator: " "))
                }
            } else if let started = activeStartedAt {
                let elapsed = max(0, Date().timeIntervalSince(started) - 0.14)
                let spokenCount = min(words.count, max(0, Int(floor(elapsed * 2.7))))
                ratio = words.isEmpty ? 0.0 : min(1.0, Double(spokenCount) / Double(words.count))
                if spokenCount > 0 {
                    parts.append(words.prefix(spokenCount).joined(separator: " "))
                }
            } else {
                ratio = 0.0
            }
        }
        return (parts.joined(separator: " "), ratio)
    }
}

private nonisolated func fetchAuraAudio(url: URL, key: String, text: String, speaker: String, model: String) async -> (data: Data?, detail: String) {
    var request = URLRequest(url: url)
    request.httpMethod = "POST"
    request.timeoutInterval = 30
    request.setValue("Bearer \(key)", forHTTPHeaderField: "authorization")
    request.setValue("application/json", forHTTPHeaderField: "content-type")
    guard let body = try? JSONSerialization.data(withJSONObject: ["text": text, "speaker": speaker, "model": model]) else {
        return (nil, "encode error")
    }
    request.httpBody = body
    do {
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else { return (nil, "non-http") }
        guard http.statusCode == 200 else { return (nil, "http \(http.statusCode)") }
        let engine = http.value(forHTTPHeaderField: "x-tts-model") ?? model
        let fallback = http.value(forHTTPHeaderField: "x-tts-fallback-from").map { " fallback-from \($0)" } ?? ""
        return (data, "ok \(data.count)B \(engine)\(fallback)")
    } catch {
        return (nil, error.localizedDescription)
    }
}
