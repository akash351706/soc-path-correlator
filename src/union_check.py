"""Added after the third collection: the union rule (shared entity OR same host within 60 s), which had been a baseline only on the
second and third collections, scored on the development collection and the first unseen collection with the same streams as before
(seeds of confirm_v2.py). Post hoc: reported as such. usage: union_check.py"""
import pickle, json, numpy as np, pandas as pd, lightgbm as lgb
import correlate as co, linker as lk
from develop_v3 import O, E, WIN, mix
Z = json.load(open('../results/v2_frozen_settings.json')); (t2, v2, _), (hg, *_), (a, b, c) = Z['learned'], Z['host_time'], Z['hybrid']; M = lgb.Booster(model_file='../results/linker_v2.txt')
class Wb:
    def predict_proba(s, X): p = M.predict(X); return np.stack([1 - p, p], 1)
def union(m, g=60):
    x, y = co.entity_any(m), co.host_time(m, g); n = len(m); i, j = [], []
    for lab in (x, y):
        first = {}
        for k in range(n): i.append(first.setdefault(lab[k], k)); j.append(k)
    return co._comp(n, i, j)
METH = {'Learned linker, version 2': lambda m: lk.cluster(len(m), *lk.score(Wb(), m), t2, v2), 'Host + time gap': lambda m: co.host_time(m, hg), 'Any shared process or logon': co.entity_any, 'Shared entity or host + time gap': union}
rows = []
for tag, D, seed in (('first unseen (EVTX-ATTACK-SAMPLES)', E, 777000), ('development (Security-Datasets)', O, 555000)):
    for w in WIN:
        for s in range(100):
            q = mix(D, sorted(D), 8, np.random.default_rng(seed + w * 100 + s), w); y = [x['y'] for x in q]
            for n, f in METH.items(): rows.append(dict(collection=tag, window=w, seed=s, method=n, **co.pairs(y, f(q))))
X = pd.DataFrame(rows); X.to_csv('../results/union_check.csv', index=False); print(X.groupby(['collection', 'method'])[['precision', 'recall', 'F1']].mean().round(3))
