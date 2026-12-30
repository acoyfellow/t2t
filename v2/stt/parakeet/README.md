# Parakeet STT for T2T (drop-in for whisper-server on :5199)

T2T's local STT was whisper.cpp `large-v3-turbo-q5_0` launched with `-nf -ac 512`:
`-nf` disables temperature fallback (so greedy decoding loops: "from the kernel, from the kernel…")
and `-ac 512` caps the audio context at ~10 s (everything after that is dropped).
This replaces it with NVIDIA **Parakeet TDT 0.6B v3** on MLX (non-autoregressive transducer: no prompt,
no 30 s window, no fallback loop) behind the exact same HTTP contract.

## Contract (unchanged)
- `GET /` and `GET /health` -> 200 when loaded and warm
- `POST /inference` multipart: `file` (WAV), `response_format`, `language`, `temperature`, `prompt`
  -> `{"text", "language", "duration", "segments", "engine", "inference_ms"}`
- `prompt` (T2T's glossary) is applied as deterministic term restoration
  (`web socket` -> `WebSocket`, `type check` -> `typecheck`), since Parakeet takes no prompt.
- `language`: Parakeet has no LID; English text is tagged `english` (keeps T2T's local translation bypass),
  anything else `auto` (cloud translator detects). v3 covers 25 European languages.

## Use
```bash
bash v2/stt/parakeet/install.sh   # isolated uv tool venv + weights; installs nothing persistent
open --env T2T_WHISPER_SERVER="$PWD/v2/stt/parakeet/parakeet-whisper-server" -a <T2T app>
```
T2T spawns the launcher as a normal child process; the server exits within ~1 s if T2T goes away
(verified: app SIGTERM -> "parent gone; exiting"), so it never outlives the app.
No LaunchAgent, no daemon (a KeepAlive LaunchAgent tripped SentinelOne persistence detection).

**Rollback:** quit T2T, open it normally (no env) -> stock `/opt/homebrew/bin/whisper-server`.
Or keep the launcher and set `T2T_STT_ENGINE=whisper`: whisper.cpp with `-nf`/`-ac 512` stripped.

## Results (M4 Pro, 32 real clips: 18 short 2-6 s, 14 long 19-30 s; identical requests incl. glossary prompt)
| engine | WER | warm p50 | warm p95 | short p50 | long p50 | loops | truncated | long clips ending transcribed |
|---|---|---|---|---|---|---|---|---|
| whisper-server as shipped (`-nf -ac 512`) | 69.2% | 537 ms | 2669 ms | 511 ms | 1849 ms | 10/32 | 11/32 | 0/14 |
| whisper-server, flags fixed (fallback) | 3.82% | 1649 ms | 2010 ms | 1580 ms | 1876 ms | 0/32 | 1/32 | - |
| **Parakeet TDT 0.6B v3** | **3.72%** | **92 ms** | **318 ms** | **76 ms** | **251 ms** | **0/32** | **0/32** | **14/14** |

End to end through the live app (`/transcribe-file`, app STT client -> :5199 -> cleaner -> translator):
short 530-582 ms -> 77-122 ms; 29.8 s clip 779 ms with 22/68 words -> 339 ms with 67/68 words.
Memory: ~1.7 GB physical footprint (MLX cache capped at 256 MB; uncapped was 4.1 GB, same latency).
Target missed: sub-200 ms holds for short dictation (p95 94 ms) but not for 20-30 s clips (~250-350 ms).

Reproduce: `bench/mkcorpus.py` (LibriSpeech dummy), `bench/mkdict.py` (macOS `say`), then
`PASSES=5 python3 bench/bench.py all.json parakeet=<port> whisper=<port>`, `bench/tailcheck.py`.
