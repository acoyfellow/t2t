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
