"""After the confirmation: the same bootstrap for version 2, which was frozen before either EVTX collection was read. Writes confirm3_extra.json"""
import sys, json, collections, numpy as np
sys.argv = ['confirm_v3.py', 'run']; s = open('confirm_v3.py').read(); exec(s[:s.index("D = pd.concat([study")])
o = {}
for tag, M, K in (('main', M2, 8), ('dense', M2, 16), ('with_singletons', M1, 30)):
    k = sorted(M); bd = collections.defaultdict(list)
    for i in range(300):
        r = np.random.default_rng(95_000 + i); pool = sorted(set(r.choice(k, len(k)))); t = collections.defaultdict(list)
        for w in WIN:
            q = mix(M, pool, min(K, len(pool)), r, w); y = [x['y'] for x in q]
            for n, f in METH.items(): t[n].append(co.pairs(y, f(q))['F1'])
        for n in METH: bd[n].append(np.mean(t[n]))
    v = np.array(bd['Learned linker, version 2']); o[tag] = {n: dict(diff=float((v - bd[n]).mean()), ci=[float(x) for x in np.quantile(v - bd[n], [.025, .975])]) for n in METH if n != 'Learned linker, version 2'}
json.dump(o, open('../results/confirm3_extra.json', 'w'), indent=1); [print(t, {n[:28]: (round(v['diff'], 3), [round(x, 3) for x in v['ci']]) for n, v in d.items()}) for t, d in o.items()]
S = json.load(open('../results/confirm3_summary.json')); [print(t, {n[:30]: {m: round(v[m], 3) for m in ('precision', 'recall', 'F1')} for n, v in S[t]['mean'].items()}) for t in o]
