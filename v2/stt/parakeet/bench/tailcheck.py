import json, sys
src = open('bench.py').read().split('rows = []')[0].split('def post')[0] + 'def ' + open('bench.py').read().split('rows = []')[0].split('def norm')[0].split('NUM = ')[0][-1:] 
ns = {}
b = open('bench.py').read()
exec('import re\n' + b[b.index('NUM = '):b.index('rows = []')], ns)
d = json.load(open('bench-final.json')); refs = {o['id']: o['ref'] for o in json.load(open('all/all.json'))}
res = {}
for eng in ('parakeet', 'whisper'):
    ok = tot = 0; ex = []
    for r in d['rows']:
        if r['engine'] != eng or r['kind'] != 'long': continue
        ref = ns['norm'](refs[r['id']]); hyp = ns['norm'](r['hyp'])
        tail = ref[-6:]  # last 6 words, spoken after ~19-29 s
        e, n = ns['wer'](tail, hyp[-6:])
        hit = e <= 2  # last 6 hyp words match the last 6 spoken words within 2 edits
        tot += 1; ok += hit
        if not hit: ex.append((r['id'].split('/')[-1], r['secs'], ' '.join(hyp[-6:])))
    res[eng] = (ok, tot, ex[:3])
    print(eng, f'ending-words present {ok}/{tot}', ex[:3])
