#!/usr/bin/env python3
"""Drop-in replacement for whisper.cpp's whisper-server, backed by NVIDIA Parakeet TDT (parakeet-mlx).

Accepts whisper-server's CLI flags (only --host/--port matter; the rest are ignored), so T2T can launch it
via T2T_WHISPER_SERVER without code changes. Contract used by T2T WhisperServer.swift:
  GET  /           -> 200 when the model is loaded and warm
  POST /inference  multipart form: file=<wav>, response_format, language, temperature, prompt
                   -> {"text", "language", "duration", "segments", "engine", "inference_ms"}
Parakeet is a non-autoregressive TDT transducer: no prompt, no temperature fallback, no 30 s/-ac window,
so no repetition loops and no truncation of long utterances.
"""
import argparse
import json
import os
import re
import struct
import sys
import threading
import time
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, HTTPServer

import numpy as np

ap = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
ap.add_argument("--host", default="127.0.0.1")
ap.add_argument("--port", type=int, default=5199)
ap.add_argument("--parakeet-model", default=os.environ.get("T2T_PARAKEET_MODEL", "mlx-community/parakeet-tdt-0.6b-v3"))
ap.add_argument("--chunk", type=float, default=float(os.environ.get("T2T_PARAKEET_CHUNK", "120")))
args, _ignored = ap.parse_known_args()  # whisper-server flags (-m/-t/-fa/-sns/-nf/-bo/-bs/-l/-ac) are ignored

import mlx.core as mx  # noqa: E402
from parakeet_mlx import from_pretrained  # noqa: E402
from parakeet_mlx.audio import get_logmel, load_audio  # noqa: E402


def log(msg):
    sys.stderr.write(f"[parakeet-server {time.strftime('%H:%M:%S')}] {msg}\n")
    sys.stderr.flush()


t0 = time.time()
MODEL = from_pretrained(args.parakeet_model)
SR = MODEL.preprocessor_config.sample_rate
mx.set_cache_limit(  # cap MLX buffer cache: 4.1 GB -> 1.7 GB footprint, same latency
    int(os.environ.get("T2T_PARAKEET_CACHE_MB", "256")) << 20)
LOCK = threading.Lock()  # MLX streams are per-thread: serve on the main thread, one request at a time
READY = False
ENGINE = "parakeet-mlx:" + args.parakeet_model.split("/")[-1]


def decode_wav(data: bytes):
    """Fast in-process RIFF decode (PCM16/PCM32/float32, any channels). Returns float32 mono or None."""
    if len(data) < 44 or data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        return None
    pos, fmt, rate, ch, bits = 12, None, None, None, None
    while pos + 8 <= len(data):
        cid, size = data[pos:pos + 4], struct.unpack("<I", data[pos + 4:pos + 8])[0]
        body = data[pos + 8:pos + 8 + size]
        if cid == b"fmt ":
            fmt, ch, rate = struct.unpack("<HHI", body[:8])
            bits = struct.unpack("<H", body[14:16])[0]
            if fmt == 0xFFFE and len(body) >= 26:  # WAVE_FORMAT_EXTENSIBLE
                fmt = struct.unpack("<H", body[24:26])[0]
        elif cid == b"data" and fmt is not None:
            if fmt == 3 and bits == 32:
                x = np.frombuffer(body[: len(body) // 4 * 4], dtype="<f4").astype(np.float32)
            elif fmt == 1 and bits == 16:
                x = np.frombuffer(body[: len(body) // 2 * 2], dtype="<i2").astype(np.float32) / 32768.0
            elif fmt == 1 and bits == 32:
                x = np.frombuffer(body[: len(body) // 4 * 4], dtype="<i4").astype(np.float32) / 2147483648.0
            else:
                return None
            if ch and ch > 1:
                x = x[: len(x) // ch * ch].reshape(-1, ch).mean(axis=1)
            if rate != SR:
                n = int(round(len(x) * SR / rate))
                x = np.interp(np.linspace(0, len(x) - 1, n), np.arange(len(x)), x).astype(np.float32)
            return x
        pos += 8 + size + (size & 1)
    return None


EN_WORDS = set("""the a an and or but is are was were be been i you he she it we they me my your our this that these
those to of in on at for with from by as not no yes do does did have has had will would can could should what when
where why how which who there here just so if then than about into out up down over all some any one two get got
let lets let's ok okay please thanks thank hey hi hello also now go going want need make like know think see""".split())


def guess_language(text: str) -> str:
    """Parakeet has no LID. Tag English so T2T keeps its local translation bypass; else 'auto' (cloud detects)."""
    if not text.strip():
        return "english"
    non_ascii = sum(1 for c in text if ord(c) > 127 and c.isalpha())
    if non_ascii > max(1, len(text) // 25):
        return "auto"
    words = re.findall(r"[A-Za-z']+", text.lower())
    if not words:
        return "auto"
    hits = sum(1 for w in words if w in EN_WORDS)
    return "english" if hits / len(words) >= 0.12 or len(words) <= 3 else "auto"


_GLOSSARY_CACHE = {}


def glossary_rules(prompt: str):
    """Parakeet takes no prompt. Emulate whisper's glossary bias deterministically: each comma-separated term
    in the client's prompt is restored when the model spells it with different case/spacing/hyphenation
    (e.g. 'web socket' -> 'WebSocket', 'type check' -> 'typecheck', 'durable object' -> 'Durable Object')."""
    if prompt in _GLOSSARY_CACHE:
        return _GLOSSARY_CACHE[prompt]
    rules = []
    for term in sorted({t.strip() for t in prompt.split(",") if t.strip()}, key=len, reverse=True):
        core = re.sub(r"[^A-Za-z0-9]", "", term)
        if len(core) < 3 or len(term) > 40:
            continue
        parts = []
        for ch in term:
            if ch.isalnum():
                parts.append(re.escape(ch))
            elif ch in " -_.":
                parts.append("")
        # optional space/hyphen between any two characters, word-bounded, case-insensitive
        pat = r"(?<![A-Za-z0-9])" + r"[ \-]?".join(p for p in parts if p) + r"(?![A-Za-z0-9])"
        rules.append((re.compile(pat, re.IGNORECASE), term))
    _GLOSSARY_CACHE[prompt] = rules
    return rules


def apply_glossary(text: str, prompt: str) -> str:
    for rx, term in glossary_rules(prompt or ""):
        text = rx.sub(term, text)
    return text


def transcribe(audio: np.ndarray):
    with LOCK:
        if len(audio) / SR <= args.chunk:
            a = mx.array(audio, dtype=mx.float32)
            res = MODEL.generate(get_logmel(a, MODEL.preprocessor_config))[0]
        else:  # very long input: library chunking with overlap
            import tempfile
            import wave
            with tempfile.NamedTemporaryFile(suffix=".wav") as f:
                with wave.open(f.name, "wb") as w:
                    w.setnchannels(1)
                    w.setsampwidth(2)
                    w.setframerate(SR)
                    w.writeframes((np.clip(audio, -1, 1) * 32767).astype("<i2").tobytes())
                res = MODEL.transcribe(f.name, chunk_duration=args.chunk, overlap_duration=15.0)
    segs = [{"id": i, "start": round(s.start, 3), "end": round(s.end, 3), "text": s.text}
            for i, s in enumerate(res.sentences)]
    return res.text.strip(), segs


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        # Single-threaded server: never hold idle keep-alive connections (NSURLSession pools them), or the
        # next client blocks until the idle one times out.
        self.send_header("Connection", "close")
        self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] in ("/", "/health"):
            return self._send(200 if READY else 503, {"status": "ok" if READY else "loading", "engine": ENGINE})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path.split("?")[0] not in ("/inference", "/v1/audio/transcriptions"):
            return self._send(404, {"error": "not found"})
        started = time.perf_counter()
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n)
        ctype = self.headers.get("Content-Type", "")
        msg = BytesParser(policy=HTTP).parsebytes(b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + raw)
        wav, prompt = None, ""
        for part in (msg.iter_parts() if msg.is_multipart() else []):
            name = part.get_param("name", header="content-disposition")
            if name == "file":
                wav = part.get_payload(decode=True)
            elif name == "prompt":
                prompt = part.get_payload(decode=True).decode("utf-8", "replace")
        if wav is None:
            return self._send(400, {"error": "multipart field 'file' required"})
        audio = decode_wav(wav)
        if audio is None:  # non-WAV upload: let ffmpeg decode it
            import tempfile
            with tempfile.NamedTemporaryFile(suffix=".bin") as f:
                f.write(wav)
                f.flush()
                audio = np.array(load_audio(f.name, SR, mx.float32))
        dur = len(audio) / SR
        if len(audio) < MODEL.preprocessor_config.hop_length * 2:
            return self._send(200, {"text": "", "language": "english", "duration": dur, "segments": [], "engine": ENGINE})
        try:
            text, segs = transcribe(audio)
            text = apply_glossary(text, prompt)
        except Exception as e:  # noqa: BLE001
            log(f"inference error: {e!r}")
            return self._send(500, {"error": str(e)})
        ms = (time.perf_counter() - started) * 1000
        log(f"{dur:.2f}s audio -> {ms:.0f}ms {len(text)} chars")
        self._send(200, {"text": text, "language": guess_language(text), "duration": round(dur, 3),
                         "segments": segs, "engine": ENGINE, "inference_ms": round(ms, 1)})


# Warm up Metal kernels so the first real dictation is not slow.
for secs in (1.0, 6.0, 25.0):
    transcribe(np.zeros(int(SR * secs), dtype=np.float32))
READY = True
log(f"{ENGINE} ready on {args.host}:{args.port} (load+warm {time.time() - t0:.1f}s)")

class Server(HTTPServer):
    def handle_error(self, request, client_address):
        # health probes with short timeouts may hang up before the reply; that is not an error
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


srv = Server((args.host, args.port), Handler)


def exit_with_parent(parent):
    # T2T spawns this as a child; if T2T quits without terminating it (e.g. SIGTERM/crash), we get
    # re-parented to launchd. Exit so the server's lifetime matches the app's, like a child should.
    while True:
        time.sleep(1.0)
        if os.getppid() != parent:
            log(f"parent {parent} gone; exiting")
            os._exit(0)


if os.environ.get("T2T_STT_EXIT_WITH_PARENT", "1") == "1" and os.getppid() > 1:
    threading.Thread(target=exit_with_parent, args=(os.getppid(),), daemon=True).start()
log(f"serving on {args.host}:{args.port}")
srv.serve_forever()
