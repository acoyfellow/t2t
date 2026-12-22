import Foundation

struct TranslationOutcome: Sendable {
    let text: String
    let translateMs: Double
    let mode: String
    let model: String
}

private final class TranslateBox: @unchecked Sendable {
    var data: Data?
    var status = 0
}

final class Translator: @unchecked Sendable {
    private let lock = NSLock()
    private var baseURL: URL?
    private var apiKey: String?
    private let session: URLSession

    init() {
        let config = URLSessionConfiguration.default
        config.httpMaximumConnectionsPerHost = 4
        config.timeoutIntervalForRequest = 4.0
        config.timeoutIntervalForResource = 5.0
        self.session = URLSession(configuration: config)
    }

    func configure(agentBase: URL, key: String) {
        lock.lock()
        self.baseURL = agentBase
        self.apiKey = key
        lock.unlock()
    }

    func prewarm() {
        lock.lock()
        let base = baseURL
        lock.unlock()
        guard let url = base?.appendingPathComponent("health") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.timeoutInterval = 2.0
        session.dataTask(with: req) { _, _, _ in }.resume()
    }

    static func deterministicClean(_ input: String) -> String {
        var s = input
            .replacingOccurrences(of: "\r\n", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .split(whereSeparator: { $0.isWhitespace })
            .joined(separator: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)

        if let re = try? NSRegularExpression(pattern: #"^(?:(?:um+|uh+|ah+|er+|like|basically)[,\s]+)+"#, options: [.caseInsensitive]) {
            let range = NSRange(s.startIndex..., in: s)
            s = re.stringByReplacingMatches(in: s, range: range, withTemplate: "")
        }

        let fixes: [(String, String, NSRegularExpression.Options)] = [
            (#"\bSQ\s*light\b"#, "SQLite", [.caseInsensitive]),
            (#"\bwall mode\b"#, "WAL mode", [.caseInsensitive]),
            (#"\bwhile mode\b"#, "WAL mode", [.caseInsensitive]),
            (#"\bpage 95\b"#, "p95", [.caseInsensitive]),
            (#"\bP\s*95\b"#, "p95", []),
            (#"\bT2-?TV2\b"#, "t2t-v2", [.caseInsensitive]),
            (#"\bAlchemy\s+Run\s*TS\b"#, "alchemy.run.ts", [.caseInsensitive]),
            (#"\bAV\s+Audio\s+Play(?:er)?\b"#, "AVAudioPlayer", [.caseInsensitive]),
            (#"\bbarge and latency\b"#, "barge-in latency", [.caseInsensitive]),
            (#"\bweb\s+socket\b"#, "WebSocket", [.caseInsensitive]),
            (#"\bdeep\s*gram\b"#, "Deepgram", [.caseInsensitive]),
            (#"\bdgram\w*(?:\s+nova[- ]?3)?"#, "Deepgram Nova-3", [.caseInsensitive]),
            (#"\bnova\s+3\b"#, "Nova-3", [.caseInsensitive]),
            (#"\baura\s+2\b"#, "Aura-2", [.caseInsensitive]),
            (#"\bNova-3,\s*Nova-3\b"#, "Nova-3", [.caseInsensitive]),
            (#"\bcloud\s*flare\s+workers\s+ai\b"#, "Cloudflare Workers AI", [.caseInsensitive]),
            (#"\bcloud\s*flare\s+workers\b"#, "Cloudflare Workers", [.caseInsensitive]),
            (#"\bdurable\s+object\b"#, "Durable Object", [.caseInsensitive]),
            (#"\bPNPM\s+Run\s+Type\s*Check\b"#, "pnpm run typecheck", [.caseInsensitive]),
            (#"\b(?:at|ed)\s*25519\b"#, "Ed25519", [.caseInsensitive]),
            (#"\bkeel\b"#, "Keel", []),
            (#"\b3\.30\s*pm\b"#, "3:30 PM", [.caseInsensitive]),
        ]
        for (pattern, replacement, options) in fixes {
            if let re = try? NSRegularExpression(pattern: pattern, options: options) {
                let range = NSRange(s.startIndex..., in: s)
                s = re.stringByReplacingMatches(in: s, range: range, withTemplate: replacement)
            }
        }
        if let first = s.first, first.isLowercase {
            s = String(first).uppercased() + s.dropFirst()
        }
        return s.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func shouldBypassCloud(_ text: String, detectedLanguage: String, targetLanguage: String) -> Bool {
        guard targetLanguage == "en" else { return false }
        let lang = detectedLanguage.lowercased()
        guard lang == "en" || lang == "english" else { return false }
        if text.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value > 0x7E }) { return false }
        let foreignPattern = #"\b(mañana|manana|que|el|la|los|las|est|les|des|und|die|der|das|por|para|con|dime|revisa|oye|hazle|corre|mais|sur|mit|bitte|porque|servidor|porta)\b"#
        if let re = try? NSRegularExpression(pattern: foreignPattern, options: [.caseInsensitive]),
           re.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) != nil {
            return false
        }
        let cleaned = deterministicClean(text)
        let ambiguityPattern = #"\b(route|root|cache|cash|their|there|they're|wait|weight|write|right|steel|steal|2,\s*2|two,\s*too|k\s+we)\b"#
        if let re = try? NSRegularExpression(pattern: ambiguityPattern, options: [.caseInsensitive]),
           re.firstMatch(in: cleaned, range: NSRange(cleaned.startIndex..., in: cleaned)) != nil {
            return false
        }
        return true
    }

    func process(_ rawText: String, detectedLanguage: String, targetLanguage: String = "en", enabled: Bool = true) -> TranslationOutcome {
        let started = CFAbsoluteTimeGetCurrent()
        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return TranslationOutcome(text: "", translateMs: 0, mode: "empty", model: "none")
        }
        if !enabled || Translator.shouldBypassCloud(trimmed, detectedLanguage: detectedLanguage, targetLanguage: targetLanguage) {
            let cleaned = Translator.deterministicClean(trimmed)
            let ms = ((CFAbsoluteTimeGetCurrent() - started) * 1000.0 * 10).rounded() / 10
            return TranslationOutcome(text: cleaned, translateMs: ms, mode: "local-bypass", model: "deterministic")
        }

        lock.lock()
        let base = baseURL
        let key = apiKey
        lock.unlock()

        guard let base, let key, !key.isEmpty else {
            let cleaned = Translator.deterministicClean(trimmed)
            let ms = ((CFAbsoluteTimeGetCurrent() - started) * 1000.0 * 10).rounded() / 10
            return TranslationOutcome(text: cleaned, translateMs: ms, mode: "offline-fallback", model: "deterministic")
        }

        let endpoint = base.appendingPathComponent("agent").appendingPathComponent("translate")
        var req = URLRequest(url: endpoint)
        req.httpMethod = "POST"
        req.timeoutInterval = 3.5
        req.setValue("Bearer \(key)", forHTTPHeaderField: "authorization")
        req.setValue("application/json", forHTTPHeaderField: "content-type")
        let payload: [String: Any] = [
            "text": trimmed,
            "sourceLanguage": detectedLanguage,
            "targetLanguage": targetLanguage,
            "model": "@cf/meta/llama-3.1-8b-instruct-fast",
            "glossary": WhisperServer.defaultGlossary,
            "fastPath": false,
        ]
        guard let body = try? JSONSerialization.data(withJSONObject: payload) else {
            return TranslationOutcome(text: Translator.deterministicClean(trimmed), translateMs: 0, mode: "encode-fallback", model: "deterministic")
        }
        req.httpBody = body

        let sem = DispatchSemaphore(value: 0)
        let box = TranslateBox()
        session.dataTask(with: req) { data, resp, _ in
            box.data = data
            box.status = (resp as? HTTPURLResponse)?.statusCode ?? 0
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 3.8)
        let ms = ((CFAbsoluteTimeGetCurrent() - started) * 1000.0 * 10).rounded() / 10

        if box.status == 200,
           let data = box.data,
           let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let translated = json["text"] as? String,
           !translated.isEmpty {
            return TranslationOutcome(
                text: translated,
                translateMs: ms,
                mode: json["mode"] as? String ?? "cloud",
                model: json["model"] as? String ?? "@cf/meta/llama-3.1-8b-instruct-fast"
            )
        }
        return TranslationOutcome(
            text: Translator.deterministicClean(trimmed),
            translateMs: ms,
            mode: "timeout-fallback",
            model: "deterministic"
        )
    }
}
