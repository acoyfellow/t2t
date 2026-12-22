import Foundation

struct SttOutcome: Sendable {
    let text: String
    let detectedLanguage: String
    let sttMs: Double
    let engine: String
    let status: Int32
    let error: String
}

private final class SyncBox<T>: @unchecked Sendable {
    var value: T
    init(_ value: T) { self.value = value }
}

final class WhisperServer: @unchecked Sendable {
    static let defaultGlossary: [String] = [
        "Cloudflare Workers", "Cloudflare Workers AI", "Durable Object", "WebSocket",
        "SQLite", "WAL", "OAuth", "PKCE", "JWT", "Kubernetes", "GraphQL", "GitHub",
        "MCP", "p95", "Keel", "Ed25519", "Deepgram", "Nova-3", "Aura-2",
        "AVAudioPlayer", "pnpm", "typecheck", "t2t-v2", "alchemy.run.ts",
        "codesign", "macOS", "Swift",
    ]

    let port: Int
    let binaryPath: String
    let modelPath: String
    let glossaryPrompt: String
    private let session: URLSession
    private var process: Process?
    private let lock = NSLock()
    private var ready = false
    var log: (String) -> Void = { _ in }

    init(port: Int = 5199) {
        self.port = port
        self.binaryPath = ProcessInfo.processInfo.environment["T2T_WHISPER_SERVER"] ?? "/opt/homebrew/bin/whisper-server"
        self.modelPath = WhisperServer.resolveModelPath()
        self.glossaryPrompt = "Technical terms: " + WhisperServer.defaultGlossary.joined(separator: ", ") + "."
        let config = URLSessionConfiguration.ephemeral
        config.httpMaximumConnectionsPerHost = 2
        config.timeoutIntervalForRequest = 15
        self.session = URLSession(configuration: config)
    }

    static func resolveModelPath() -> String {
        if let env = ProcessInfo.processInfo.environment["T2T_WHISPER_MODEL"], !env.isEmpty {
            return env
        }
        let cache = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".cache/whisper")
        let preferred = [
            "ggml-large-v3-turbo-q5_0.bin",
            "ggml-small-q5_1.bin",
            "ggml-base.en.bin",
        ]
        for file in preferred {
            let path = cache.appendingPathComponent(file).path
            if FileManager.default.fileExists(atPath: path) {
                return path
            }
        }
        return cache.appendingPathComponent("ggml-base.en.bin").path
    }

    var isReady: Bool {
        lock.lock()
        defer { lock.unlock() }
        return ready && (process?.isRunning == true)
    }

    var modelName: String {
        URL(fileURLWithPath: modelPath).lastPathComponent
    }

    func start() {
        guard FileManager.default.isExecutableFile(atPath: binaryPath),
              FileManager.default.fileExists(atPath: modelPath) else {
            log("whisper-server unavailable (binary=\(binaryPath) model=\(modelPath))")
            return
        }
        stopOrphanOnPort()
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: binaryPath)
        proc.qualityOfService = .userInteractive
        proc.arguments = [
            "-m", modelPath,
            "--host", "127.0.0.1",
            "--port", String(port),
            "-t", "4",
            "-fa",
            "-sns",
            "-nf",
            "-bo", "1",
            "-bs", "1",
            "-l", "auto",
            "-ac", "512",
        ]
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            lock.lock()
            process = proc
            ready = false
            lock.unlock()
            log("whisper-server starting on 127.0.0.1:\(port) model=\(modelName)")
            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                self?.waitUntilReady()
            }
        } catch {
            log("whisper-server failed to launch: \(error)")
        }
    }

    func stop() {
        lock.lock()
        let proc = process
        process = nil
        ready = false
        lock.unlock()
        if let proc, proc.isRunning {
            proc.terminate()
        }
    }

    private func stopOrphanOnPort() {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
        p.arguments = ["-ti", "tcp:\(port)"]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        do {
            try p.run()
            p.waitUntilExit()
            let text = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            for line in text.split(separator: "\n") {
                if let pid = Int32(line.trimmingCharacters(in: .whitespacesAndNewlines)), pid > 0 {
                    kill(pid, SIGTERM)
                }
            }
            if !text.isEmpty { usleep(200_000) }
        } catch {}
    }

    private func waitUntilReady() {
        guard let url = URL(string: "http://127.0.0.1:\(port)/") else { return }
        for _ in 0..<120 {
            var req = URLRequest(url: url)
            req.timeoutInterval = 0.5
            let sem = DispatchSemaphore(value: 0)
            let okBox = SyncBox(false)
            session.dataTask(with: req) { _, resp, _ in
                if let http = resp as? HTTPURLResponse, http.statusCode == 200 { okBox.value = true }
                sem.signal()
            }.resume()
            _ = sem.wait(timeout: .now() + 0.6)
            if okBox.value {
                lock.lock()
                ready = true
                lock.unlock()
                log("whisper-server ready on 127.0.0.1:\(port) model=\(modelName)")
                return
            }
            usleep(100_000)
        }
        log("whisper-server timed out waiting for readiness")
    }

    func transcribe(wav: URL) -> SttOutcome? {
        guard isReady,
              let wavData = try? Data(contentsOf: wav),
              let url = URL(string: "http://127.0.0.1:\(port)/inference") else {
            return nil
        }
        let started = CFAbsoluteTimeGetCurrent()
        let boundary = "T2TBoundary-\(UUID().uuidString)"
        var body = Data()
        func appendField(_ name: String, _ value: String) {
            body.append("--\(boundary)\r\n".data(using: .utf8)!)
            body.append("Content-Disposition: form-data; name=\"\(name)\"\r\n\r\n".data(using: .utf8)!)
            body.append("\(value)\r\n".data(using: .utf8)!)
        }
        appendField("response_format", "verbose_json")
        appendField("language", "auto")
        appendField("temperature", "0.0")
        appendField("prompt", glossaryPrompt)
        body.append("--\(boundary)\r\n".data(using: .utf8)!)
        body.append("Content-Disposition: form-data; name=\"file\"; filename=\"audio.wav\"\r\n".data(using: .utf8)!)
        body.append("Content-Type: audio/wav\r\n\r\n".data(using: .utf8)!)
        body.append(wavData)
        body.append("\r\n--\(boundary)--\r\n".data(using: .utf8)!)

        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 15
        req.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        req.httpBody = body

        let sem = DispatchSemaphore(value: 0)
        let resBox = SyncBox<(Data?, Int, String?)>((nil, 0, nil))
        session.dataTask(with: req) { data, resp, err in
            resBox.value = (data, (resp as? HTTPURLResponse)?.statusCode ?? 0, err?.localizedDescription)
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 16)
        let elapsedMs = (CFAbsoluteTimeGetCurrent() - started) * 1000.0
        let (resultData, statusCode, reqError) = resBox.value

        guard statusCode == 200,
              let data = resultData,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return SttOutcome(
                text: "",
                detectedLanguage: "unknown",
                sttMs: elapsedMs,
                engine: "whisper-server:\(modelName)",
                status: Int32(statusCode == 0 ? -1 : statusCode),
                error: reqError ?? "http \(statusCode)"
            )
        }
        let rawText = (json["text"] as? String ?? "")
            .replacingOccurrences(of: "\r\n", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .split(whereSeparator: { $0.isWhitespace })
            .joined(separator: " ")
        let lang = (json["language"] as? String ?? "auto").lowercased()
        return SttOutcome(
            text: rawText,
            detectedLanguage: lang,
            sttMs: (elapsedMs * 10).rounded() / 10,
            engine: "whisper-server:\(modelName)",
            status: 0,
            error: ""
        )
    }
}
