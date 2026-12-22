import AVFoundation
import CoreMedia
import Foundation

@MainActor
final class Dictation {
    private var activeCapture: CaptureRunner?
    private var runtimeErrorObserver: NSObjectProtocol?
    private let sessionQueue = DispatchQueue(label: "dev.coey.t2t.capture.session")
    private let sampleQueue = DispatchQueue(label: "dev.coey.t2t.capture.sample")
    private let meter = AudioMeter()
    private let recorder = PCMRecorder()
    var log: (String) -> Void = { _ in }
    var onLevel: (Double) -> Void = { _ in }
    var onSegment: (String) -> Void = { _ in }
    private var levelTimer: Timer?
    private var segmentTimer: Timer?
    private var cut = 0
    private var heardSpeech = false
    private var noiseFloor: Float = 0.01
    private var pending: Task<Void, Never>?
    private var pieces: [String] = []
    private var session = 0
    private var continuousMode = false
    private var bargeInTimer: Timer?
    private var bargeInFrames = 0
    var isSpeakingProvider: () -> Bool = { false }
    var onBargeIn: () -> Void = {}
    var onCallUtterance: (String) -> Void = { _ in }
    var isCapturing: Bool { activeCapture != nil }

    var pauseSeconds: Double {
        let saved = UserDefaults.standard.object(forKey: "pastePauseSeconds") as? Double ?? 0.38
        return min(max(saved, 0.2), 3.0)
    }
    private var minimumSegmentSeconds: Double { max(0.55, pauseSeconds * 1.8) }
    private let maximumSegmentSeconds = 10.0

    let whisperServer = WhisperServer()
    let translator = Translator()
    private(set) var lastSttMs: Double = 0
    private(set) var lastTranslateMs: Double = 0
    private(set) var lastDetectedLanguage = "auto"
    private(set) var lastTranslateMode = "none"
    private(set) var lastTranslateModel = "none"

    private let whisper = ProcessInfo.processInfo.environment["T2T_WHISPER"] ?? "/opt/homebrew/bin/whisper-cli"
    private let model = ProcessInfo.processInfo.environment["T2T_WHISPER_MODEL"]
        ?? WhisperServer.resolveModelPath()

    var translateEnabled: Bool {
        UserDefaults.standard.object(forKey: "translateEnabled") as? Bool ?? true
    }

    var targetLanguage: String {
        UserDefaults.standard.string(forKey: "targetLanguage") ?? "en"
    }

    func startServices(agentBase: URL?, apiKey: String?) {
        whisperServer.log = { [weak self] line in self?.log(line) }
        whisperServer.start()
        if let agentBase, let apiKey {
            translator.configure(agentBase: agentBase, key: apiKey)
            translator.prewarm()
        }
    }

    func stopServices() {
        whisperServer.stop()
    }

    func transcribeFileSync(_ wav: URL) -> [String: Any] {
        let stt = runSttFile(wav, server: whisperServer, whisper: whisper, model: model)
        let cleanedRaw = cleanSegment(stt.text)
        let tr = translator.process(cleanedRaw, detectedLanguage: stt.detectedLanguage, targetLanguage: targetLanguage, enabled: translateEnabled)
        lastSttMs = stt.sttMs
        lastTranslateMs = tr.translateMs
        lastDetectedLanguage = stt.detectedLanguage
        lastTranslateMode = tr.mode
        lastTranslateModel = tr.model
        return [
            "ok": stt.status == 0,
            "raw": cleanedRaw,
            "text": tr.text,
            "detectedLanguage": stt.detectedLanguage,
            "engine": stt.engine,
            "mode": tr.mode,
            "model": tr.model,
            "sttMs": stt.sttMs,
            "translateMs": tr.translateMs,
            "totalMs": ((stt.sttMs + tr.translateMs) * 10).rounded() / 10,
            "error": stt.error,
        ]
    }

    func start() throws {
        continuousMode = false
        try beginCapture(continuous: false)
    }

    func startContinuous() throws {
        continuousMode = true
        try beginCapture(continuous: true)
    }

    func stopContinuous() {
        continuousMode = false
        levelTimer?.invalidate()
        levelTimer = nil
        segmentTimer?.invalidate()
        segmentTimer = nil
        bargeInTimer?.invalidate()
        bargeInTimer = nil
        bargeInFrames = 0
        onLevel(0)
        teardownCapture()
        session += 1
        recorder.reset()
        cut = 0
        heardSpeech = false
        pieces = []
        pending = nil
        log("continuous call capture stopped")
    }

    private func beginCapture(continuous: Bool) throws {
        teardownCapture()
        translator.prewarm()
        session += 1
        meter.reset()
        recorder.reset()
        cut = 0
        heardSpeech = false
        noiseFloor = 0.01
        pieces = []
        pending = nil
        bargeInFrames = 0

        guard let device = AVCaptureDevice.default(for: .audio) else {
            throw NSError(domain: "dev.coey.t2t", code: 1, userInfo: [NSLocalizedDescriptionKey: "no default audio input device"])
        }
        let input = try AVCaptureDeviceInput(device: device)
        let output = AVCaptureAudioDataOutput()
        output.audioSettings = [
            AVFormatIDKey: kAudioFormatLinearPCM,
            AVSampleRateKey: 16000.0,
            AVNumberOfChannelsKey: 1,
            AVLinearPCMBitDepthKey: 32,
            AVLinearPCMIsFloatKey: true,
            AVLinearPCMIsBigEndianKey: false,
            AVLinearPCMIsNonInterleaved: false,
        ]
        let delegate = CaptureDelegate(meter: meter, recorder: recorder)
        output.setSampleBufferDelegate(delegate, queue: sampleQueue)

        let capture = AVCaptureSession()
        capture.beginConfiguration()
        guard capture.canAddInput(input), capture.canAddOutput(output) else {
            capture.commitConfiguration()
            throw NSError(domain: "dev.coey.t2t", code: 2, userInfo: [NSLocalizedDescriptionKey: "cannot attach audio input/output to capture session"])
        }
        capture.addInput(input)
        capture.addOutput(output)
        capture.commitConfiguration()

        runtimeErrorObserver = NotificationCenter.default.addObserver(
            forName: .AVCaptureSessionRuntimeError,
            object: capture,
            queue: .main
        ) { [weak self] notification in
            let errText = (notification.userInfo?[AVCaptureSessionErrorKey] as? Error).map { "\($0)" } ?? "unknown"
            Task { @MainActor [weak self] in
                self?.log("dictation capture runtime error: \(errText)")
            }
        }

        let runner = CaptureRunner(session: capture, delegate: delegate, sessionQueue: sessionQueue, sampleQueue: sampleQueue)
        activeCapture = runner
        runner.start()
        log("\(continuous ? "call" : "dictation") start: 16000.0Hz/1ch [\(device.localizedName)]")

        levelTimer?.invalidate()
        levelTimer = Timer.scheduledTimer(withTimeInterval: 1.0 / 30, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.onLevel(normalizedLevel(self.meter.current))
            }
        }
        segmentTimer?.invalidate()
        segmentTimer = Timer.scheduledTimer(withTimeInterval: 0.1, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.checkForPause() }
        }
        bargeInTimer?.invalidate()
        bargeInTimer = nil
        if continuous {
            bargeInTimer = Timer.scheduledTimer(withTimeInterval: 0.02, repeats: true) { [weak self] _ in
                MainActor.assumeIsolated { self?.checkBargeIn() }
            }
        }
    }

    private func checkBargeIn() {
        guard continuousMode, isSpeakingProvider() else {
            bargeInFrames = 0
            return
        }
        let threshold = max(noiseFloor * 6.0, 0.09)
        if meter.current > threshold {
            bargeInFrames += 1
            if bargeInFrames >= 5 {
                bargeInFrames = 0
                onBargeIn()
            }
        } else {
            bargeInFrames = 0
        }
    }

    private func teardownCapture() {
        if let observer = runtimeErrorObserver {
            NotificationCenter.default.removeObserver(observer)
            runtimeErrorObserver = nil
        }
        if let runner = activeCapture {
            activeCapture = nil
            runner.stopAsync()
        }
    }

    private func checkForPause() {
        let rate = recorder.rate
        let total = recorder.count
        let window = Int(rate * 0.1)
        guard total - cut > window else { return }
        if continuousMode && isSpeakingProvider() {
            if total - cut > Int(rate * 2.0) {
                recorder.trimPrefix(total - window)
                cut = 0
            }
            return
        }
        let recent = recorder.rms(from: total - window, to: total)
        noiseFloor = min(max(noiseFloor * 0.995 + recent * 0.005, 0.002), max(recent, 0.002))
        let speechThreshold = max(noiseFloor * 3, 0.006)
        if recent > speechThreshold { heardSpeech = true }
        let length = Double(total - cut) / rate
        let pauseWindow = Int(rate * pauseSeconds)
        let quiet = total - cut > pauseWindow && recorder.rms(from: total - pauseWindow, to: total) < max(noiseFloor * 2, 0.004)
        if heardSpeech && length >= minimumSegmentSeconds && quiet {
            emit(upTo: total, final: false)
        } else if !heardSpeech && continuousMode && length >= 4.0 {
            recorder.trimPrefix(total - window)
            cut = 0
        } else if length >= maximumSegmentSeconds {
            emit(upTo: total, final: false)
        }
    }

    private func emit(upTo end: Int, final: Bool) {
        let start = cut
        let spoke = heardSpeech
        heardSpeech = false
        let samples = recorder.slice16k(from: start, to: end)
        if continuousMode {
            recorder.trimPrefix(end)
            cut = 0
        } else {
            cut = end
        }
        guard spoke || final, samples.count > 16000 / 4 else { return }
        let whisper = self.whisper
        let model = self.model
        let server = self.whisperServer
        let translator = self.translator
        let doTranslate = self.translateEnabled
        let targetLang = self.targetLanguage
        let previous = pending
        let current = session
        let isContinuous = continuousMode
        pending = Task {
            await previous?.value
            let outcome = await Task.detached {
                let stt = runSttSamples(samples, server: server, whisper: whisper, model: model)
                let cleanedRaw = cleanSegment(stt.text)
                let tr = translator.process(cleanedRaw, detectedLanguage: stt.detectedLanguage, targetLanguage: targetLang, enabled: doTranslate)
                return (stt, cleanedRaw, tr)
            }.value
            guard current == self.session else { return }
            let (stt, _, tr) = outcome
            self.lastSttMs = stt.sttMs
            self.lastTranslateMs = tr.translateMs
            self.lastDetectedLanguage = stt.detectedLanguage
            self.lastTranslateMode = tr.mode
            self.lastTranslateModel = tr.model
            self.log("segment \(String(format: "%.1f", Double(samples.count) / 16000))s lang=\(stt.detectedLanguage) stt=\(String(format: "%.0f", stt.sttMs))ms tr=\(String(format: "%.0f", tr.translateMs))ms (\(tr.mode)) exit=\(stt.status) \(stt.error.prefix(120))")
            guard !tr.text.isEmpty else { return }
            if isContinuous {
                self.onCallUtterance(tr.text)
                return
            }
            self.pieces.append(tr.text)
            self.onSegment(self.pieces.count == 1 ? tr.text : " " + tr.text)
        }
    }

    func replay(_ file: URL, done: @escaping (String) -> Void) {
        guard let audio = try? AVAudioFile(forReading: file),
              let buffer = AVAudioPCMBuffer(pcmFormat: audio.processingFormat, frameCapacity: AVAudioFrameCount(audio.length)),
              (try? audio.read(into: buffer)) != nil,
              let channel = buffer.floatChannelData?[0] else {
            log("replay: cannot read \(file.path)")
            return done("")
        }
        session += 1
        recorder.reset()
        cut = 0
        heardSpeech = false
        noiseFloor = 0.01
        pieces = []
        pending = nil
        let sourceRate = audio.processingFormat.sampleRate
        let all = Array(UnsafeBufferPointer(start: channel, count: Int(buffer.frameLength)))
        let step = Int(sourceRate * 0.1)
        Task {
            var offset = 0
            while offset < all.count {
                recorder.appendSamples(Array(all[offset..<min(all.count, offset + step)]), rate: sourceRate)
                offset += step
                checkForPause()
                try? await Task.sleep(for: .milliseconds(100))
            }
            emit(upTo: recorder.count, final: true)
            await pending?.value
            done(pieces.joined(separator: " "))
        }
    }

    func stop(_ done: @escaping (String) -> Void) {
        levelTimer?.invalidate()
        levelTimer = nil
        segmentTimer?.invalidate()
        segmentTimer = nil
        onLevel(0)
        if let observer = runtimeErrorObserver {
            NotificationCenter.default.removeObserver(observer)
            runtimeErrorObserver = nil
        }
        let runner = activeCapture
        activeCapture = nil
        let current = session
        Task { @MainActor [weak self] in
            if let runner {
                await runner.stopAndDrain()
            }
            guard let self, self.session == current else { return }
            self.log("dictation stop: buffers=\(self.meter.buffers) peak=\(String(format: "%.4f", self.meter.peak)) seconds=\(String(format: "%.2f", Double(self.recorder.count) / self.recorder.rate))")
            self.emit(upTo: self.recorder.count, final: true)
            let last = self.pending
            await last?.value
            guard self.session == current else { return }
            done(self.pieces.joined(separator: " "))
        }
    }
}

nonisolated func cleanSegment(_ text: String) -> String {
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    let noise: Set<String> = ["", "you", "you.", "thank you.", "thanks for watching!", "(silence)", "[silence]", "[blank_audio]"]
    return noise.contains(trimmed.lowercased()) ? "" : trimmed
}

nonisolated func runSttSamples(_ samples: [Float], server: WhisperServer, whisper: String, model: String) -> SttOutcome {
    let wav = FileManager.default.temporaryDirectory.appendingPathComponent("t2t-\(UUID().uuidString).wav")
    do { try writeWav(samples, to: wav) } catch {
        return SttOutcome(text: "", detectedLanguage: "unknown", sttMs: 0, engine: "wav-error", status: -1, error: "wav write failed: \(error)")
    }
    defer { try? FileManager.default.removeItem(at: wav) }
    return runSttFile(wav, server: server, whisper: whisper, model: model)
}

nonisolated func runSttFile(_ wav: URL, server: WhisperServer, whisper: String, model: String) -> SttOutcome {
    if let warm = server.transcribe(wav: wav), warm.status == 0 {
        return warm
    }
    let started = CFAbsoluteTimeGetCurrent()
    let fallback = transcribe(whisper: whisper, model: model, wav: wav)
    let ms = ((CFAbsoluteTimeGetCurrent() - started) * 1000.0 * 10).rounded() / 10
    return SttOutcome(
        text: fallback.text,
        detectedLanguage: "auto",
        sttMs: ms,
        engine: "whisper-cli",
        status: fallback.status,
        error: fallback.error
    )
}

nonisolated func transcribeSamples(_ samples: [Float], whisper: String, model: String) -> WhisperResult {
    let wav = FileManager.default.temporaryDirectory.appendingPathComponent("t2t-\(UUID().uuidString).wav")
    do { try writeWav(samples, to: wav) } catch {
        return WhisperResult(text: "", status: -1, error: "wav write failed: \(error)")
    }
    defer { try? FileManager.default.removeItem(at: wav) }
    return transcribe(whisper: whisper, model: model, wav: wav)
}

nonisolated func requestSpeechAndMicAccess(_ done: @escaping @Sendable (Bool) -> Void) {
    AVCaptureDevice.requestAccess(for: .audio) { @Sendable mic in done(mic) }
}

struct WhisperResult: Sendable {
    let text: String
    let status: Int32
    let error: String
}

nonisolated func transcribe(whisper: String, model: String, wav: URL) -> WhisperResult {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: whisper)
    process.arguments = ["-m", model, "-f", wav.path, "-nt", "-np", "-l", "en"]
    let out = Pipe()
    let err = Pipe()
    process.standardOutput = out
    process.standardError = err
    do { try process.run() } catch {
        return WhisperResult(text: "", status: -1, error: "\(error)")
    }
    let output = out.fileHandleForReading.readDataToEndOfFile()
    let failure = err.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    let text = String(decoding: output, as: UTF8.self)
        .split(separator: "\n")
        .map { $0.trimmingCharacters(in: .whitespaces) }
        .filter { !$0.isEmpty && !$0.hasPrefix("[") }
        .joined(separator: " ")
        .trimmingCharacters(in: .whitespacesAndNewlines)
    let errorText = process.terminationStatus == 0 ? "" : String(decoding: failure.suffix(400), as: UTF8.self)
    return WhisperResult(text: text, status: process.terminationStatus, error: errorText)
}

nonisolated func writeWav(_ samples: [Float], to url: URL) throws {
    var data = Data()
    let rate: UInt32 = 16000
    let byteCount = UInt32(samples.count * 2)
    func append<T: FixedWidthInteger>(_ value: T) { withUnsafeBytes(of: value.littleEndian) { data.append(contentsOf: $0) } }
    data.append(contentsOf: Array("RIFF".utf8)); append(UInt32(36) + byteCount)
    data.append(contentsOf: Array("WAVEfmt ".utf8)); append(UInt32(16)); append(UInt16(1)); append(UInt16(1))
    append(rate); append(rate * 2); append(UInt16(2)); append(UInt16(16))
    data.append(contentsOf: Array("data".utf8)); append(byteCount)
    for sample in samples { append(Int16(max(-1, min(1, sample)) * Float(Int16.max))) }
    try data.write(to: url)
}

final class CaptureRunner: @unchecked Sendable {
    private let session: AVCaptureSession
    private let delegate: CaptureDelegate
    private let sessionQueue: DispatchQueue
    private let sampleQueue: DispatchQueue

    init(session: AVCaptureSession, delegate: CaptureDelegate, sessionQueue: DispatchQueue, sampleQueue: DispatchQueue) {
        self.session = session
        self.delegate = delegate
        self.sessionQueue = sessionQueue
        self.sampleQueue = sampleQueue
    }

    func start() {
        sessionQueue.async {
            self.session.startRunning()
        }
    }

    func stopAsync() {
        delegate.deactivate()
        sessionQueue.async {
            self.session.stopRunning()
        }
    }

    func stopAndDrain() async {
        await withCheckedContinuation { continuation in
            sessionQueue.async {
                self.session.stopRunning()
                self.delegate.deactivate()
                self.sampleQueue.sync {}
                continuation.resume()
            }
        }
    }
}

final class CaptureDelegate: NSObject, AVCaptureAudioDataOutputSampleBufferDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var active = true
    private let meter: AudioMeter
    private let recorder: PCMRecorder

    init(meter: AudioMeter, recorder: PCMRecorder) {
        self.meter = meter
        self.recorder = recorder
    }

    func deactivate() {
        lock.withLock { active = false }
    }

    func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer, from connection: AVCaptureConnection) {
        let isActive = lock.withLock { active }
        guard isActive else { return }
        guard let block = CMSampleBufferGetDataBuffer(sampleBuffer) else { return }
        let sampleRate: Double
        if let desc = CMSampleBufferGetFormatDescription(sampleBuffer),
           let asbd = CMAudioFormatDescriptionGetStreamBasicDescription(desc),
           asbd.pointee.mSampleRate > 0 {
            sampleRate = asbd.pointee.mSampleRate
        } else {
            sampleRate = 16000
        }
        let samples = extractFloatSamples(from: block)
        guard !samples.isEmpty else { return }
        meter.recordSamples(samples)
        recorder.appendSamples(samples, rate: sampleRate)
    }
}

nonisolated func extractFloatSamples(from block: CMBlockBuffer) -> [Float] {
    var lengthAtOffset = 0
    var totalLength = 0
    var pointer: UnsafeMutablePointer<Int8>?
    let status = CMBlockBufferGetDataPointer(
        block,
        atOffset: 0,
        lengthAtOffsetOut: &lengthAtOffset,
        totalLengthOut: &totalLength,
        dataPointerOut: &pointer
    )
    let sampleCount = totalLength / MemoryLayout<Float>.size
    guard status == kCMBlockBufferNoErr, sampleCount > 0 else { return [] }
    if let pointer, lengthAtOffset == totalLength {
        return pointer.withMemoryRebound(to: Float.self, capacity: sampleCount) {
            Array(UnsafeBufferPointer(start: $0, count: sampleCount))
        }
    }
    var output = [Float](repeating: 0, count: sampleCount)
    let copyStatus = output.withUnsafeMutableBytes { raw -> OSStatus in
        guard let base = raw.baseAddress else { return -1 }
        return CMBlockBufferCopyDataBytes(block, atOffset: 0, dataLength: sampleCount * MemoryLayout<Float>.size, destination: base)
    }
    return copyStatus == kCMBlockBufferNoErr ? output : []
}

final class PCMRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var samples: [Float] = []
    private var lastRate: Double = 0
    private var phase: Double = 0
    private var previousSample: Float = 0

    func reset() {
        lock.withLock {
            samples = []
            lastRate = 0
            phase = 0
            previousSample = 0
        }
    }

    var rate: Double { 16000 }
    var count: Int { lock.withLock { samples.count } }

    func rms(from start: Int, to end: Int) -> Float {
        lock.withLock {
            let lower = max(0, start)
            let upper = min(samples.count, end)
            guard upper > lower else { return 0 }
            var energy: Float = 0
            for index in lower..<upper { energy += samples[index] * samples[index] }
            return (energy / Float(upper - lower)).squareRoot()
        }
    }

    func slice16k(from start: Int, to end: Int) -> [Float] {
        lock.withLock {
            let lower = max(0, start)
            let upper = min(samples.count, end)
            return upper > lower ? Array(samples[lower..<upper]) : []
        }
    }

    func trimPrefix(_ countToDrop: Int) {
        lock.withLock {
            guard countToDrop > 0 else { return }
            if countToDrop >= samples.count {
                samples.removeAll(keepingCapacity: true)
            } else {
                samples.removeFirst(countToDrop)
            }
        }
    }

    func appendSamples(_ chunk: [Float], rate sourceRate: Double) {
        guard !chunk.isEmpty, sourceRate > 0 else { return }
        lock.withLock {
            if abs(sourceRate - 16000) < 1 {
                samples.append(contentsOf: chunk)
                lastRate = 16000
                phase = 0
                previousSample = chunk[chunk.count - 1]
                return
            }
            if abs(sourceRate - lastRate) >= 1 {
                lastRate = sourceRate
                phase = 0
                previousSample = chunk[0]
            }
            let ratio = sourceRate / 16000.0
            let limit = Double(chunk.count - 1)
            if phase < -1 { phase = 0 }
            while phase < limit {
                let index = Int(floor(phase))
                let frac = Float(phase - Double(index))
                let s0 = index < 0 ? previousSample : chunk[index]
                let s1 = chunk[index + 1]
                samples.append(s0 + (s1 - s0) * frac)
                phase += ratio
            }
            phase -= Double(chunk.count)
            previousSample = chunk[chunk.count - 1]
        }
    }

    func append(_ buffer: AVAudioPCMBuffer) {
        let frames = Int(buffer.frameLength)
        guard frames > 0, let channel = buffer.floatChannelData?[0] else { return }
        let chunk = Array(UnsafeBufferPointer(start: channel, count: frames))
        appendSamples(chunk, rate: buffer.format.sampleRate)
    }

    func drain16k() -> [Float] {
        lock.withLock { samples }
    }
}

final class AudioMeter: @unchecked Sendable {
    private let lock = NSLock()
    private var bufferCount = 0
    private var peakLevel: Float = 0
    private var latestLevel: Float = 0
    var current: Float { lock.withLock { latestLevel } }
    var buffers: Int { lock.withLock { bufferCount } }
    var peak: Float { lock.withLock { peakLevel } }
    func reset() { lock.withLock { bufferCount = 0; peakLevel = 0; latestLevel = 0 } }
    func recordSamples(_ samples: [Float]) {
        var level: Float = 0
        var energy: Float = 0
        let frames = samples.count
        for sample in samples {
            level = max(level, abs(sample))
            energy += sample * sample
        }
        let rms = frames > 0 ? (energy / Float(frames)).squareRoot() : 0
        lock.withLock { bufferCount += 1; peakLevel = max(peakLevel, level); latestLevel = rms }
    }
}

nonisolated func normalizedLevel(_ rms: Float) -> Double {
    guard rms > 0 else { return 0 }
    let decibels = 20 * log10(Double(rms))
    return min(1, max(0, (decibels + 55) / 45))
}
