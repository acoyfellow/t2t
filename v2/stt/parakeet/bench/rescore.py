import json, sys, importlib.util, types
src = open('bench.py').read().split('rows = []')[0]
ns = {}; exec(src.replace("servers = {k: v for k, v in (a.split('=') for a in sys.argv[2:])}", 'servers={}').replace("corpus = json.load(open(sys.argv[1]))", 'corpus=[]'), ns)
d = json.load(open(sys.argv[1])); refs = {o['id']: o['ref'] for o in json.load(open(sys.argv[2]))}
for r in d['rows']:
    h = ns['norm'](r['hyp']); r['loop'] = ns['loops'](h)
    e, n = ns['wer'](ns['norm'](refs[r['id']]), h); r['errs'], r['words'], r['coverage'] = e, n, round(len(h)/max(1,n),3)
for eng in sorted({r['engine'] for r in d['rows']}):
  for kind in ('short','long','all'):
    rs=[r for r in d['rows'] if r['engine']==eng and (kind=='all' or r['kind']==kind)]
    print(eng, kind, 'clips', len(rs), 'WER%', round(100*sum(r['errs'] for r in rs)/sum(r['words'] for r in rs),2), 'loops', sum(1 for r in rs if r['loop']), 'trunc<85%', sum(1 for r in rs if r['coverage']<.85), 'overlong>115%', sum(1 for r in rs if r['coverage']>1.15))
