"""Leave one collection out. After the third test, the linker is retrained on three of the four collections and scored on the fourth,
for each of the four. The model recipe and the clustering settings are those of version 3 (fixed before any of this was run), so
nothing is tuned on the held-out collection. Baselines are scored on the same streams. usage: loco.py"""
import pickle, json, numpy as np, pandas as pd
import correlate as co, linker as lk, develop_v3 as d3
from develop_v3 import WIN, mix
TH, VOTE = .2, .3; COLS = d3.SETS['all']; hg = json.load(open('../results/v2_frozen_settings.json'))['host_time'][0]
rd = lambda f, k: {n: v for n, v in ((r['name'], co.prepare(r)) for r in pickle.load(open('../results/' + f, 'rb'))) if len(v) >= k}
C = {'Security-Datasets': {k: v for k, v in rd('alerts.pkl', 3).items() if not k.startswith('apt29')}, 'EVTX-ATTACK-SAMPLES': rd('alerts_evtx.pkl', 3), 'EVTX-to-MITRE-Attack': rd('alerts_mitre.pkl', 2), 'Splunk attack data': rd('alerts_splunk.pkl', 2)}
def union(m, g=60):
    x, y = co.entity_any(m), co.host_time(m, g); n = len(m); i, j = [], []
    for lab in (x, y):
        first = {}
        for k in range(n): i.append(first.setdefault(lab[k], k)); j.append(k)
    return co._comp(n, i, j)
rows = []
for h, (held, D) in enumerate(C.items()):
    tr = [mix(T, sorted(T), 8, np.random.default_rng(5_000_000 + 1000 * h + 100 * c + s), w) for c, (n, T) in enumerate(C.items()) if n != held for w in WIN for s in range(16)]
    M = d3.train(tr, COLS); print('trained without', held, flush=True)
    meth = {'Learned linker, trained on the other three': lambda q: lk.cluster(len(q), *d3.score(M, COLS, q), TH, VOTE), 'Shared entity or host + time gap': union, 'Any shared process or logon': co.entity_any, 'Host + time gap': lambda q: co.host_time(q, hg)}
    for w in WIN:
        for s in range(60):
            q = mix(D, sorted(D), 8, np.random.default_rng(6_000_000 + 1000 * h + w + s), w); y = [a['y'] for a in q]
            for n, f in meth.items(): rows.append(dict(held_out=held, window=w, seed=s, method=n, **co.pairs(y, f(q))))
    print(pd.DataFrame(rows).query('held_out == @held').groupby('method').F1.mean().round(3).to_dict(), flush=True)
X = pd.DataFrame(rows); X.to_csv('../results/loco.csv', index=False)
T = X.groupby(['held_out', 'method']).F1.mean().unstack(); T.loc['worst'] = T.min(); print(T.round(3).T.to_string())
