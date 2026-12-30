import json, re, sys, time, uuid, urllib.request, statistics, hashlib, os
GLOSSARY = "Cloudflare Workers, Cloudflare Workers AI, Durable Object, WebSocket, SQLite, WAL, OAuth, PKCE, JWT, Kubernetes, GraphQL, GitHub, MCP, p95, Keel, Ed25519, Deepgram, Nova-3, Aura-2, AVAudioPlayer, pnpm, typecheck, t2t-v2, alchemy.run.ts, codesign, macOS, Swift"
servers = {k: v for k, v in (a.split('=') for a in sys.argv[2:])}
corpus = json.load(open(sys.argv[1]))
PASSES = int(os.environ.get('PASSES', '3'))
def post(port, path):
    b = 'b' + uuid.uuid4().hex
    body = b''
    for k, v in [('response_format', 'verbose_json'), ('language', 'auto'), ('temperature', '0.0'), ('prompt', GLOSSARY)]:
        body += f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
    body += f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="audio.wav"\r\nContent-Type: audio/wav\r\n\r\n'.encode() + open(path, 'rb').read() + f'\r\n--{b}--\r\n'.encode()
    req = urllib.request.Request(f'http://127.0.0.1:{port}/inference', data=body, headers={'Content-Type': f'multipart/form-data; boundary={b}'})
    t = time.perf_counter()
    j = json.loads(urllib.request.urlopen(req, timeout=60).read())
    return j, (time.perf_counter() - t) * 1000
NUM = {'mr': 'mister', 'mrs': 'missus', 'dr': 'doctor'}
def norm(s):
    s = s.lower().replace('-', ' ')
    s = re.sub(r"[^a-z0-9' ]+", ' ', s)
    return [NUM.get(w, w) for w in s.replace("'", '').split()]
def wer(r, h):
    d = list(range(len(h) + 1))
    for i in range(1, len(r) + 1):
        p, d[0] = d[0], i
        for j in range(1, len(h) + 1):
            p, d[j] = d[j], min(d[j] + 1, d[j - 1] + 1, p + (r[i - 1] != h[j - 1]))
    return d[len(h)], len(r)
def loops(h):
    # 1-3 word n-gram x3 back to back, or a 4-40 word phrase repeated x2 back to back
    for n in range(1, 41):
        k = 3 if n < 4 else 2
        for i in range(len(h) - k * n + 1):
            if all(h[i:i + n] == h[i + m * n:i + (m + 1) * n] for m in range(1, k)):
                return ' '.join(h[i:i + n])
    return None
rows = []
for name, port in servers.items():
    for c in corpus:
        lat = []
        for p in range(PASSES):
            j, ms = post(port, f"{os.path.dirname(sys.argv[1])}/{c['id']}.wav")
            lat.append(ms)
        r, h = norm(c['ref']), norm(j.get('text', ''))
        e, n = wer(r, h)
        rows.append({'engine': name, 'id': c['id'], 'kind': c['kind'], 'secs': c['secs'], 'lat_ms': [round(x) for x in lat], 'errs': e, 'words': n,
                     'hyp_words': len(h), 'coverage': round(len(h) / max(1, n), 3), 'loop': loops(h), 'lang': j.get('language'), 'hyp': j.get('text', '')})
        print(json.dumps(rows[-1])[:240], flush=True)
summ = {}
for name in servers:
    for kind in ('short', 'long', 'all'):
        rs = [r for r in rows if r['engine'] == name and (kind == 'all' or r['kind'] == kind)]
        if not rs: continue
        warm = sorted(x for r in rs for x in r['lat_ms'][1:])
        cold = sorted(r['lat_ms'][0] for r in rs)
        q = lambda a, f: a[min(len(a) - 1, int(f * len(a)))]
        summ[f'{name}/{kind}'] = {'clips': len(rs), 'audio_s': round(sum(r['secs'] for r in rs), 1), 'WER%': round(100 * sum(r['errs'] for r in rs) / sum(r['words'] for r in rs), 2),
            'warm_p50': q(warm, .5), 'warm_p95': q(warm, .95), 'first_p50': q(cold, .5), 'max': max(max(r['lat_ms']) for r in rs),
            'loops': sum(1 for r in rs if r['loop']), 'truncated(<85%)': sum(1 for r in rs if r['coverage'] < .85), 'overlong(>115%)': sum(1 for r in rs if r['coverage'] > 1.15), 'min_coverage': min(r['coverage'] for r in rs),
            'lang_english': sum(1 for r in rs if (r['lang'] or '').startswith('en'))}
out = {'rows': rows, 'summary': summ}
fn = os.environ.get('OUT', 'bench.json')
json.dump(out, open(fn, 'w'), indent=1)
for k, v in summ.items(): print('SUMMARY', k, json.dumps(v))
print('sha256', hashlib.sha256(open(fn, 'rb').read()).hexdigest())
