# t2t v2 roadmap

Specs only. Nothing here is implemented until Jordan asks for a spike.

## 1. Duplex speculative voice-tool scheduler

Source: https://spore.customer0.dev/apps/acoyfellow/duplex-timeline/ (distilled 2026-12-30).

**Goal:** bring post-utterance latency for Voice -> MCP / Keeper / Command / live-translation close to 0 ms,
without premature pastes or side effects when the speaker corrects themselves mid-sentence ("wait, actually...").

### Pieces

1. **Rolling partial transcripts while the mic is hot.**
   - Use Parakeet's short-clip speed (~76 ms p50, see `v2/stt/parakeet/README.md`) to transcribe the growing buffer every ~350-500 ms.
   - Tag each utterance with a monotonic `utteranceEpoch`. Increment it on self-correction or retarget.
2. **Strict read/write action classifier** in `bridge/mcp-host.mjs` and `keeper`.
   - **Read-only lane (may prefire mid-sentence):** context lookups, keeper/memory search, read-only MCP tools, glossary and translation drafts. Must cancel fast (`AbortController`, ~12 ms target) when the partial changes.
   - **Side-effect lane (held behind an end-of-utterance write lock):** paste/type into the active window, Enter/Send, shell execution, mutating MCP tools. Runs only after end of utterance (`eouSilenceMs`) plus a final commit. Dropped cleanly if interrupted or retargeted.
   - Unknown or unclassified tools default to the side-effect lane.
3. **Stale-result suppression.** Discard any speculative read or draft whose `utteranceEpoch` no longer matches the active epoch, so superseded partials never reach the final output.
4. **Benchmark harness.** A seeded set of mid-sentence self-correction and interrupt utterances, measuring:
   - median and p95 time-to-first-action (TTFA);
   - `unwanted_side_effects` (must be 0);
   - `stale_results_delivered` (must be 0).

### Notes and open questions

- Parakeet serves one request at a time, so rolling partials compete with final transcription. The final pass must take priority (drop queued partials).
- Partial cadence costs about one Parakeet pass per 350-500 ms of speech. Measure CPU/GPU and battery impact.
- Self-correction detection needs its own labeled set ("wait", "actually", "no,", restarts), separate from the benchmark utterances.

## 2. In-app native STT (whisper.blood pattern)

Source: https://github.com/Heman10x-NGU/whisper.blood (MIT, self-reported 403 KB binary, ~304 MB RAM, 8-lane batched Metal decode).

- **Why:** a codesigned Blood + Metal engine inside `T2T-Blood.app` removes the Python runtime (and its EDR friction) and cuts RAM from 1.6 GB (Parakeet) to ~300 MB.
- **Caveats:**
  - Still autoregressive Whisper, so loops are possible without a repetition guard.
  - Batching helps long files, not 3 s dictation.
  - English-only base.en and small.en models today.
  - Needs Blood 0.0.22; T2T-Blood builds with 0.0.19.
- **Eval:** run the same 32 clips through `v2/stt/parakeet/bench/` (WER, loops, truncation, p50/p95, RAM), building in an isolated directory only.
