# Findings

## Iteration 1

- `t2t` v2 already runs as a signed Swift shell (`dev.coey.t2t`), local MCP host (`:5196`), Svelte 5 UI (`:5197`), control server (`:5198`), and Cloudflare Durable Object (`t2t-v2.customer0.dev`).
- Replacing `SIGTERM` with `SIGKILL` on `/usr/bin/say` plus a word-rate heard-prefix estimator enables single-digit millisecond speech stop and an explicit heard ledger sent to the Durable Object.
- Stacking `/Users/jcoeyman/cloudflare/keel/src/*.ts` directly via Node 26 native TypeScript gives real Ed25519 artifact-bound proofs and a verified hash-chained decision log without duplicating crypto code.
- Live receipts are written by `scripts/living-gate.mjs` into `notebook/receipts/`.
- Live 4-model benchmark (`notebook/experiments/model-bench.mjs`, receipt `notebook/receipts/model-bench-latest.json`) ran simple + `keeper.self_inspect` tool turns on `t2t-v2.customer0.dev`:
  - `gpt-6-luna`: simple 1048 ms ($0.00273), tool 2367 ms ($0.00075)
  - `claude-haiku-5-5`: simple 1070 ms ($0.00398), tool 2097 ms ($0.00114)
  - `claude-sonnet-5-5`: simple 860 ms ($0.10126), tool 3044 ms ($0.10017)
  - `claude-opus-5-5`: simple 1422 ms ($0.01300), tool 3146 ms ($0.02575)
  - All four called `keeper.self_inspect` cleanly. `gpt-6-luna` and `claude-haiku-5-5` win for continuous voice loop cost and speed.

## Iteration 2

- Fixed focus stealing across the native shell and Keeper:
  - Added `LSUIElement = true` in `scripts/build-shell.sh`, switched `App.swift` to `NSApp.setActivationPolicy(.accessory)`, replaced `NSWindow` with non-activating `NSPanel` subclasses in `Overlay.swift`, `AgentWindows.swift` (`orderBack(nil)`), `Settings.swift`, and `OffscreenRecorder.swift`, and switched `keeper/keeper.mjs` restarts to `open -g`.
  - Verified live: frontmost macOS app never switches to `T2T` before, during, or after call mode or restarts.
- Merged streaming neural voice pipeline into the Durable Object (`worker/src/agent.ts`, `worker/src/index.ts`):
  - `POST /agent/tts` synthesizes MP3 via `@cf/deepgram/aura-2-en`.
  - `GET /agent/voice-ws` streams 16 kHz Int16 PCM into `@cf/deepgram/flux`, runs `@cf/meta/llama-3.1-8b-instruct-fast`, and streams `@cf/deepgram/aura-2-en` MP3 back (`llmMs=141`, `ttsMs=529`, `firstAudioMs=670 ms`).
  - Note: in Cloudflare `workerd`, binary WebSocket messages arrive as `[object Blob]`; handling `Blob.arrayBuffer()` before forwarding to Flux unlocked real streaming recognition.
- Upgraded `shell/Sources/T2T/Speech.swift` to play `@cf/deepgram/aura-2-en` MP3 via `AVAudioPlayer` with automatic `/usr/bin/say` fallback, recording exact `playedRatio` on barge-in (`stopMs=11.15 ms`, `playedRatio=0.145`, `heard=13/103`).
- Added semantic turn-taking (`350 ms` complete, `1600 ms` continuation, `700 ms` neutral) and ambient standby/active/muted wake-latch (`shared/turn-taking.mjs`, `CallMode.swift`).
- Added hot-reloadable sandboxed policy host (`policy/policy-host.mjs`, `~/.config/t2t/t2t.config.mjs`) with last-known-good fallback and Hex local API detection, exposed via `keeper.policy_status` and `keeper.policy_apply`.
- Built native Rust + `anomalyco/rune` GPU HUD prototype (`v2/rune-hud`) with interactive unit test and headless Metal PNG receipts (`active-call`, `minimal`, `self-fix`).
- Gates: `convergence-gate.mjs` **6/6 PASS** and `living-gate.mjs` **8/8 PASS** (18/18 Keel chain records valid).
- Boundary check: `t2t` owns voice, HUD, Durable Object memory, local policy, and `keeper`/`keel` self-update. Desktop GUI actuation stays strictly inside `hand`, called by `t2t` over MCP (`v2/bridge/mcp.local.json`).

## Iteration 3 — Translation Quality & Speed Research + Hill-Climb

- Built an 18-utterance deterministic 16 kHz audio eval set (`notebook/evals/translation-eval.json`, `notebook/experiments/build-eval-audio.mjs`) covering 6 categories: multilingual ES/FR/DE, multilingual JA/ZH/PT, code-switching, technical glossary English, homophones + punctuation, and fast noisy speech (`1.35x` rate + pink noise).
- Audited baseline T2T v2 (`Dictation.swift`): cold-spawned `whisper-cli` per segment on English-only `ggml-base.en.bin` (`-l en`), 550 ms fixed silence window, no glossary prompt, no translation/cleanup stage, and a clipboard restore race in `Paste.swift`.
  - Baseline receipt (`notebook/receipts/translation-baseline.json`): overall quality **39.25** (chrF 40.33, term recall **28.57%**, punct 68.89), STT p50 **238.5 ms** / p95 **699.9 ms**, multilingual quality **4.30–8.14**.
- Benchmarked 14 engine/model combinations across local Metal `whisper-server` (`base.en`, `small-q5_1`, `large-v3-turbo-q5_0`, `large-v3-turbo-q8_0`, `-ac` 320/384/512/1500, `-nf`), Workers AI `@cf/deepgram/nova-3`, `@cf/openai/whisper-large-v3-turbo`, `@cf/meta/m2m100-1.2b`, `@cf/meta/llama-3.2-3b-instruct`, `@cf/meta/llama-3.1-8b-instruct-fast`, and `@cf/meta/llama-3.3-70b-instruct-fp8-fast` (`notebook/receipts/translation-matrix.json`, `translation-hillclimb-iter1.json`, `translation-hillclimb-iter2.json`).
  - Key findings:
    - Scaling `whisper-server` `-ac 1500 -> 512` cut local Metal `large-v3-turbo-q5_0` latency **2.7x** (`1613 ms -> 558 ms`, covering up to 10.24 s segments with zero truncation).
    - `q5_0` (547 MB) beat `q8_0` (834 MB) on both speed and memory on Apple Silicon Metal.
    - Adding `ProcessInfo.beginActivity(.latencyCritical)` + `Process.qualityOfService = .userInteractive` eliminated macOS `LSUIElement` background GPU throttling (**1621 ms -> 558 ms** inside live `T2T.app`).
    - Splitting translation vs strict copy-edit prompts with a language-agnostic source-overlap escalation guard (`llama-3.1-8b-instruct-fast` -> `llama-3.3-70b-instruct-fp8-fast` on untranslated outputs) plus a `0 ms` local deterministic bypass for clean English delivered the best Pareto frontier.
- Shipped into live `T2T.app` + `t2t-v2.customer0.dev`:
  - `shell/Sources/T2T/WhisperServer.swift`: persistent warm local Metal `whisper-server` (`127.0.0.1:5199`, `ggml-large-v3-turbo-q5_0.bin`, `-ac 512 -fa -sns -nf -bo 1 -bs 1`, glossary prompt).
  - `shell/Sources/T2T/Translator.swift`: Tier-0 local deterministic bypass (`0 ms`) + Tier-1 HTTP/2 keep-alive `/agent/translate` client with capture-start pre-warming.
  - `shell/Sources/T2T/Dictation.swift`: tightened default silence endpoint `0.55 s -> 0.38 s`, tightened acoustic barge-in (`0.09`, 5 frames, active audio only), exposed `/transcribe-file` and stage timings.
  - `shell/Sources/T2T/Paste.swift`: fixed rapid-paste clipboard race with monotonic `generation` + `NSPasteboard.changeCount`.
  - `worker/src/agent.ts`: `/agent/transcribe`, `/agent/translate` with source-overlap auto-escalation guard, and Aura-2 retry.
- Live `T2T.app` production scorecard (`notebook/receipts/translation-live-scorecard.json`):
  - Overall quality: **39.25 -> 89.77 (+50.52)**
  - chrF: **40.33 -> 86.71 (+46.38)**
  - Technical term recall: **28.57% -> 93.33% (+64.76%)**
  - Punctuation & cleanliness: **68.89 -> 97.22 (+28.33)**
  - STT p95 inside live `T2T.app`: **699.9 ms -> 645.1 ms (-54.8 ms)**; clean English translation overhead: **0.0 ms**; multilingual translation p50: **279.9 ms**.
- Regression gates: `convergence-gate.mjs` **6/6 PASS** and `living-gate.mjs` **8/8 PASS** (33/33 Keel chain records valid).
