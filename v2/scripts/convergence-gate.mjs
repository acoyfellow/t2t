import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const V2_ROOT = join(import.meta.dirname, '..');
const RECEIPTS_DIR = join(V2_ROOT, 'notebook', 'receipts');
const TMP_DIR = join(V2_ROOT, '.tmp', 'convergence');
mkdirSync(RECEIPTS_DIR, { recursive: true });
mkdirSync(TMP_DIR, { recursive: true });

const key = readFileSync(join(V2_ROOT, '.secrets', 'key'), 'utf8').trim();
const agentHttp = process.env.T2T_URL ?? 'https://t2t-v2.customer0.dev';
const agentWs = agentHttp.replace(/^http/, 'ws');
const shell = process.env.T2T_SHELL_URL ?? 'http://127.0.0.1:5198';
const mcpHost = 'http://127.0.0.1:5196';
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const results = [];
const record = (id, name, ok, detail) => {
  results.push({ id, name, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name} · ${detail}`);
};

const getJson = async (url, init) => {
  const res = await fetch(url, init);
  if (!res.ok) throw new Error(`${url} -> HTTP ${res.status}`);
  return res.json();
};

const checkAuraTtsEndpoint = async () => {
  const t0 = Date.now();
  const res = await fetch(`${agentHttp}/agent/tts`, {
    method: 'POST',
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    body: JSON.stringify({ text: 'Aura two neural speech is live on the durable object.', speaker: 'luna' }),
  });
  const buf = await res.arrayBuffer();
  const engine = res.headers.get('x-tts-engine');
  const ttsMs = Number(res.headers.get('x-tts-ms') ?? 0);
  const ok = res.status === 200 && buf.byteLength > 5000 && engine === 'aura-2';
  record('aura-2-tts', 'DO /agent/tts synthesizes real @cf/deepgram/aura-2-en MP3', ok, `status=${res.status} bytes=${buf.byteLength} engine=${engine} ttsMs=${ttsMs} wallMs=${Date.now() - t0}`);
};

const checkVoiceWsStreaming = async () => {
  const wavPath = join(TMP_DIR, 'fixture-16k.wav');
  execFileSync('say', ['-o', wavPath, '--file-format=WAVE', '--data-format=LEI16@16000', '--channels=1', 'Hello, what is two plus two?']);
  const wav = readFileSync(wavPath);
  const dataOffset = wav.indexOf(Buffer.from('data')) + 8;
  const pcmSpeech = wav.subarray(dataOffset);
  const pcmSilence = Buffer.alloc(16000 * 2 * 3);
  const pcm = Buffer.concat([pcmSpeech, pcmSilence]);
  rmSync(wavPath, { force: true });

  const outcome = await new Promise((resolve) => {
    const ws = new WebSocket(`${agentWs}/agent/voice-ws?key=${encodeURIComponent(key)}&speaker=luna`);
    let readyMsg = null;
    let voiceTurn = null;
    let binaryBytes = 0;
    let sawFluxEvent = false;
    let streaming = false;
    const timer = setTimeout(() => {
      try { ws.close(); } catch {}
      resolve({ readyMsg, voiceTurn, binaryBytes, sawFluxEvent, timedOut: true });
    }, 30000);

    ws.addEventListener('message', async (event) => {
      if (typeof event.data === 'string') {
        const msg = JSON.parse(event.data);
        if (msg.type === 'ready' && !streaming) {
          readyMsg = msg;
          streaming = true;
          const chunkSize = 3200;
          for (let offset = 0; offset < pcm.length; offset += chunkSize) {
            if (ws.readyState !== WebSocket.OPEN || voiceTurn) break;
            ws.send(pcm.subarray(offset, Math.min(pcm.length, offset + chunkSize)));
            await pause(100);
          }
        } else if (msg.type === 'barge_in' || msg.type === 'interim') {
          sawFluxEvent = true;
        } else if (msg.type === 'voice_turn') {
          voiceTurn = msg;
          clearTimeout(timer);
          try { ws.close(); } catch {}
          resolve({ readyMsg, voiceTurn, binaryBytes, sawFluxEvent, timedOut: false });
        }
      } else {
        const ab = event.data instanceof Blob ? await event.data.arrayBuffer() : event.data;
        binaryBytes += ab.byteLength;
      }
    });

    ws.addEventListener('error', (err) => {
      clearTimeout(timer);
      resolve({ readyMsg, voiceTurn, binaryBytes, error: String(err.message ?? 'ws error') });
    });
  });

  const ok =
    outcome.readyMsg?.stt === '@cf/deepgram/flux' &&
    outcome.readyMsg?.tts === '@cf/deepgram/aura-2-en' &&
    outcome.voiceTurn?.mode === 'ws_flux' &&
    outcome.binaryBytes > 3000 &&
    Boolean(outcome.voiceTurn?.transcript) &&
    Boolean(outcome.voiceTurn?.reply);
  record(
    'voice-ws-flux-aura',
    'DO /agent/voice-ws streams 16kHz PCM through Flux STT + fast LLM + Aura-2 MP3',
    ok,
    `mode=${outcome.voiceTurn?.mode} stt=${outcome.readyMsg?.stt} llmMs=${outcome.voiceTurn?.llmMs} ttsMs=${outcome.voiceTurn?.ttsMs} firstAudioMs=${outcome.voiceTurn?.firstAudioMs} mp3Bytes=${outcome.binaryBytes} transcript="${(outcome.voiceTurn?.transcript ?? '').slice(0, 40)}" reply="${(outcome.voiceTurn?.reply ?? '').slice(0, 50)}"`,
  );
};

const checkNativeAuraBargeInAndRatio = async () => {
  await getJson(`${shell}/set?key=ttsEngine&value=aura-2`);
  await getJson(`${shell}/call-start`);
  await getJson(`${shell}/call-ambient?mode=active`);
  const turnId = `aura-barge-${Date.now()}`;
  const text =
    'Deepgram Aura two neural speech is now streaming through Apple audio player for exact barge in testing.';
  await getJson(`${shell}/speak?turnId=${encodeURIComponent(turnId)}&text=${encodeURIComponent(text)}`);
  let playing = false;
  for (let i = 0; i < 100 && !playing; i++) {
    await pause(150);
    const st = await getJson(`${shell}/call-state`);
    playing = st.audioPlaying === true;
  }
  await pause(900);
  const barged = await getJson(`${shell}/barge-in?reason=convergence-aura`);
  const ledger = barged.ledger ?? barged.heardLedger;
  await getJson(`${shell}/call-stop`);
  const ok =
    playing &&
    Boolean(ledger) &&
    ledger.ttsEngine === 'aura-2' &&
    ledger.interrupted === true &&
    typeof ledger.interruptLatencyMs === 'number' &&
    ledger.interruptLatencyMs <= 100 &&
    typeof ledger.playedRatio === 'number' &&
    ledger.playedRatio > 0 &&
    ledger.playedRatio < 1 &&
    ledger.heard.length > 0 &&
    ledger.heard.length < ledger.generated.length;
  record(
    'native-aura-barge-in',
    'native T2T Speaker plays Aura-2 via AVAudioPlayer, stops <=100ms, and computes exact playedRatio',
    ok,
    `playing=${playing} engine=${ledger?.ttsEngine} stopMs=${ledger?.interruptLatencyMs} ratio=${ledger?.playedRatio} heard=${ledger?.heard?.length}/${ledger?.generated?.length}`,
  );
};

const checkAmbientAndPolicy = async () => {
  execFileSync(process.execPath, [
    '--test',
    join(V2_ROOT, 'shared', 'machines.test.mjs'),
    join(V2_ROOT, 'shared', 'turn-taking.test.mjs'),
    join(V2_ROOT, 'policy', 'policy.test.mjs'),
  ], { stdio: 'ignore' });

  const ambientStandby = await getJson(`${shell}/call-ambient?mode=standby`);
  const beforeTurns = ambientStandby.turnCount;
  await getJson(`${shell}/call-utterance?text=${encodeURIComponent('random background chatter without wake word')}`);
  const afterIgnored = await getJson(`${shell}/call-state`);
  await getJson(`${shell}/call-ambient?mode=active`);

  const refreshed = await getJson(`${mcpHost}/refresh`, {
    method: 'POST',
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    body: JSON.stringify({ server: 'keeper' }),
  });
  const policyCall = await getJson(`${mcpHost}/call`, {
    method: 'POST',
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    body: JSON.stringify({ server: 'keeper', tool: 'policy_apply', arguments: { text: 'Um, check the status' } }),
  });
  const parsed = JSON.parse(policyCall.text);
  const ok =
    ambientStandby.ambientMode === 'standby' &&
    afterIgnored.turnCount === beforeTurns &&
    refreshed.state === 'connected' &&
    policyCall.ok === true &&
    parsed.text === 'check the status';
  record(
    'ambient-and-hot-policy',
    'semantic turn-taking, standby wake-latch, and hot-reloadable t2t.config.mjs policy pass live',
    ok,
    `standbyIgnored=${afterIgnored.turnCount === beforeTurns} policyApplied="${parsed.text}" hexLocal=${parsed.status?.hexLocalApi?.available}`,
  );
};

const checkRuneHud = async () => {
  const manifest = join(V2_ROOT, 'rune-hud', 'Cargo.toml');
  execFileSync('cargo', ['test', '--manifest-path', manifest], { stdio: 'ignore' });
  const scenes = ['active-call', 'minimal', 'self-fix'];
  const sizes = {};
  for (const scene of scenes) {
    const outPng = join(RECEIPTS_DIR, `t2t-rune-hud-${scene}.png`);
    execFileSync('cargo', ['run', '--quiet', '--manifest-path', manifest, '--', '--snap', outPng, '--scene', scene], { stdio: 'ignore' });
    const bytes = readFileSync(outPng);
    const isPng = bytes.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
    if (!isPng || bytes.length < 5000) throw new Error(`invalid png for ${scene}`);
    sizes[scene] = bytes.length;
  }
  record(
    'rune-gpu-hud',
    'native Rust + anomalyco/rune GPU HUD passes unit tests and renders headless Metal PNGs',
    Object.keys(sizes).length === scenes.length,
    Object.entries(sizes).map(([k, v]) => `${k}=${v}B`).join(' '),
  );
};

const checkNoFocusSteal = async () => {
  const frontmost = () =>
    execFileSync('osascript', ['-e', 'tell application "System Events" to get name of first process whose frontmost is true'], {
      encoding: 'utf8',
    }).trim();
  const before = frontmost();
  await getJson(`${shell}/call-start`);
  await pause(200);
  const duringCall = frontmost();
  await getJson(`${shell}/call-stop`);
  await pause(200);
  const after = frontmost();
  const lsui = execFileSync('plutil', ['-extract', 'LSUIElement', 'raw', '/Applications/T2T.app/Contents/Info.plist'], {
    encoding: 'utf8',
  }).trim();
  const ok = lsui === 'true' && duringCall !== 'T2T' && duringCall !== 't2t' && after !== 'T2T' && after !== 't2t';
  record(
    'no-focus-steal',
    'T2T runs as LSUIElement background agent and never steals cursor focus',
    ok,
    `LSUIElement=${lsui} frontmost before="${before}" during="${duringCall}" after="${after}"`,
  );
};

await checkNoFocusSteal();
await checkAuraTtsEndpoint();
await checkVoiceWsStreaming();
await checkNativeAuraBargeInAndRatio();
await checkAmbientAndPolicy();
await checkRuneHud();

const receiptPath = join(RECEIPTS_DIR, 'convergence-gate-latest.json');
const summary = {
  at: new Date().toISOString(),
  passed: results.filter((r) => r.ok).length,
  total: results.length,
  results,
};
writeFileSync(receiptPath, `${JSON.stringify(summary, null, 2)}\n`);
console.log(`${summary.passed}/${summary.total} convergence checks pass · receipt ${receiptPath}`);
process.exit(summary.passed === summary.total ? 0 : 1);
