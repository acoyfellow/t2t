import pyarrow.parquet as pq, io, json, wave, numpy as np, soundfile as sf, os
t = pq.read_table('ls-dummy/clean/validation-00000-of-00001.parquet').to_pylist()
out = []
def w(name, x, sr, text, kind):
    if sr != 16000:
        n = int(len(x)*16000/sr); x = np.interp(np.linspace(0,len(x)-1,n), np.arange(len(x)), x)
    sf.write(f'corpus/{name}.wav', x.astype(np.float32), 16000, subtype='FLOAT')
    out.append({'id': name, 'kind': kind, 'secs': round(len(x)/16000,2), 'ref': text})
clips = []
for r in t:
    x, sr = sf.read(io.BytesIO(r['audio']['bytes']), dtype='float32')
    clips.append((x, sr, r['text'].lower()))
# short real speech: 12 clips between 2 and 6 s
sidx = [k for k, c in enumerate(clips) if 2 <= len(c[0])/c[1] <= 6][:12]; short = [clips[k] for k in sidx]
for i, (x, sr, txt) in enumerate(short): w(f'ls-short-{i:02d}', x, sr, txt, 'short')
# long real speech: concatenate consecutive clips (0.4 s gap) into 20-30 s utterances
rest = [c for k, c in enumerate(clips) if k not in sidx]
i = j = 0
while j < len(rest) and i < 10:
    xs, txt, dur = [], [], 0
    while j < len(rest) and dur < 22:
        x, sr, tx = rest[j]; j += 1
        if sr != 16000: continue
        xs += [x, np.zeros(6400, np.float32)]; txt.append(tx); dur += len(x)/16000 + 0.4
    if 20 <= dur <= 32:
        w(f'ls-long-{i:02d}', np.concatenate(xs), 16000, ' '.join(txt), 'long'); i += 1
json.dump(out, open('corpus/ls.json', 'w'), indent=1)
print(len(out), sum(1 for o in out if o['kind']=='short'), sum(1 for o in out if o['kind']=='long'))
