"""Duration-aware variants of the linker, scored with the leave-one-collection-out protocol of loco.py (same streams and seeds).
All variants were defined before this run; every one is reported. usage: loco2.py
  no clock      : the linker without any timing feature (log gap, host order, host rate, trees between)
  relative gap  : the raw gap is replaced by the gap divided by the median gap between alerts on that host in the stream
  linker + entity: the learned linker, and in addition every pair that shares a process or logon is joined (union of the two partitions)"""
import pickle, json, math, numpy as np, pandas as pd, collections
import correlate as co, linker as lk, develop_v3 as d3
from develop_v3 import WIN, mix
TH, VOTE = .2, .3; ALL = d3.SETS['all']; NOCLK = [k for k, f in enumerate(lk.F) if f not in ('log_gap', 'host_order', 'host_rate', 'trees_between')]
rd = lambda f, k: {n: v for n, v in ((r['name'], co.prepare(r)) for r in pickle.load(open('../results/' + f, 'rb'))) if len(v) >= k}
C = {'Security-Datasets': {k: v for k, v in rd('alerts.pkl', 3).items() if not k.startswith('apt29')}, 'EVTX-ATTACK-SAMPLES': rd('alerts_evtx.pkl', 3), 'EVTX-to-MITRE-Attack': rd('alerts_mitre.pkl', 2), 'Splunk attack data': rd('alerts_splunk.pkl', 2)}
GAP = lk.F.index('log_gap')
def feats_rel(q, P):
    X = lk.pair_features(q, P); H = collections.defaultdict(list)
    for a in q: H[a['host']].append(a['t'])
    med = {h: max(float(np.median(np.diff(sorted(t)))) if len(t) > 1 else 1., 1.) for h, t in H.items()}
    for n, (i, j) in enumerate(P): X[n, GAP] = math.log1p(max(q[j]['t'] - q[i]['t'], 0) / med[q[j]['host']])
    return X
def train(tr, cols, rel=False):
    X, Y, Wt = [], [], []
    for q in tr:
        P = lk.candidates(q); F = feats_rel(q, P) if rel else lk.pair_features(q, P); X.append(F[:, cols]); y = np.array([q[i]['y'] == q[j]['y'] for i, j in P], int); Y.append(y); Wt.append(np.full(len(y), 1 / max(len(y), 1)))
    import lightgbm as lgb
    return lgb.LGBMClassifier(n_estimators=200, learning_rate=.05, num_leaves=15, min_child_samples=100, subsample=.8, subsample_freq=1, colsample_bytree=.8, reg_lambda=5, random_state=7, n_jobs=1, verbose=-1).fit(np.vstack(X), np.concatenate(Y), sample_weight=np.concatenate(Wt) * 1e3)
def link(M, cols, q, rel=False):
    P = lk.candidates(q)
    if not P: return np.arange(len(q))
    F = feats_rel(q, P) if rel else lk.pair_features(q, P); return lk.cluster(len(q), list(P), M.predict_proba(F[:, cols])[:, 1], TH, VOTE)
def join(*labs):
    n = len(labs[0]); i, j = [], []
    for lab in labs:
        first = {}
        for k in range(n): i.append(first.setdefault(lab[k], k)); j.append(k)
    return co._comp(n, i, j)
rows = []
for h, (held, D) in enumerate(C.items()):
    tr = [mix(T, sorted(T), 8, np.random.default_rng(5_000_000 + 1000 * h + 100 * c + s), w) for c, (n, T) in enumerate(C.items()) if n != held for w in WIN for s in range(16)]
    Ma, Mn, Mr = train(tr, ALL), train(tr, NOCLK), train(tr, ALL, True); print('trained without', held, flush=True)
    meth = {'Learned linker': lambda q: link(Ma, ALL, q), 'No clock': lambda q: link(Mn, NOCLK, q), 'Relative gap': lambda q: link(Mr, ALL, q, True), 'Linker + entity': lambda q: join(link(Ma, ALL, q), co.entity_any(q)), 'Shared entity or host + time gap': lambda q: join(co.entity_any(q), co.host_time(q, 60))}
    for w in WIN:
        for s in range(60):
            q = mix(D, sorted(D), 8, np.random.default_rng(6_000_000 + 1000 * h + w + s), w); y = [a['y'] for a in q]
            for n, f in meth.items(): rows.append(dict(held_out=held, window=w, seed=s, method=n, **co.pairs(y, f(q))))
    print(pd.DataFrame(rows).query('held_out == @held').groupby('method').F1.mean().round(3).to_dict(), flush=True)
X = pd.DataFrame(rows); X.to_csv('../results/loco2.csv', index=False)
T = X.groupby(['held_out', 'method']).F1.mean().unstack(); print(T.round(3).T.assign(mean=T.mean().round(3), worst=T.min().round(3)).to_string())
