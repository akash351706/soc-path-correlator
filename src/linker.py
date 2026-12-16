"""Learned alert linking: a pairwise model of 'same activity', then thresholded components."""
import numpy as np, collections, math, lightgbm as lgb
import correlate as co
F = ['same_process', 'lineage', 'same_logon', 'same_user', 'same_object', 'same_source', 'same_host', 'log_gap', 'same_rule', 'shared_tactic', 'same_image', 'host_order', 'host_rate', 'trees_between', 'level_min', 'level_max']
def candidates(A, near=12, ent=12, span=7200):
    """pairs worth scoring: close neighbours on the host, and neighbours on each shared entity"""
    o = sorted(range(len(A)), key=lambda k: A[k]['t']); P = {}; H = collections.defaultdict(list); E = collections.defaultdict(list)
    for k in o:
        a = A[k]; L = H[a['host']]
        for r, j in enumerate(reversed(L[-near:]), 1):
            if a['t'] - A[j]['t'] <= span: P[j, k] = r
        L.append(k)
        for ty, v in {(x[0], x[1]) for x in a['ent']}:
            q = E[ty, v]
            for j in q[-ent:]:
                if j != k and a['t'] - A[j]['t'] <= span: P.setdefault((j, k), near + 1)
            q.append(k)
    return P
def pair_features(A, P):
    ents = [{} for _ in A]
    for d, a in zip(ents, A):
        for ty, v, w in a['ent']: d[ty, v] = max(d.get((ty, v), 0), w)
    tree = co.entity_any(A, ('p',)) if A else []; H = collections.defaultdict(list)
    for k, a in enumerate(A): H[a['host']].append((a['t'], k))
    T = {}
    for h, L in H.items(): L.sort(); T[h] = (np.array([x[0] for x in L]), [tree[x[1]] for x in L])
    X = np.zeros((len(P), len(F)), np.float32)
    for n, ((i, j), r) in enumerate(P.items()):
        a, b, di, dj = A[i], A[j], ents[i], ents[j]; s = collections.defaultdict(float); dt = b['t'] - a['t']
        small, big = (di, dj) if len(di) < len(dj) else (dj, di)
        for e, w in small.items():
            if e in big: s[e[0]] = max(s[e[0]], min(w, big[e]))
        t, tr = T[b['host']]; lo, hi = np.searchsorted(t, [b['t'] - 60, b['t'] + 60]); l2, h2 = np.searchsorted(t, [a['t'], b['t'] + 1e-6])
        X[n] = (bool(a['guid']) and a['guid'] == b['guid'], s['p'], s['l'] > 0, s['u'] > 0, s['f'], s['src'], a['host'] == b['host'], math.log1p(max(dt, 0)), a['rule'] == b['rule'], bool(set(a['tactic']) & set(b['tactic'])), bool(a['image']) and a['image'].lower() == b['image'].lower(), min(r, 13), hi - lo, min(len(set(tr[l2:h2])), 20), min(a['level'], b['level']), max(a['level'], b['level']))
    return X
def fit(streams, seed=7):
    X, y, w = [], [], []
    for m in streams:
        P = candidates(m); x = pair_features(m, P); q = np.array([m[i]['y'] == m[j]['y'] for i, j in P], int); X.append(x); y.append(q); w.append(np.full(len(q), 1 / max(len(q), 1)))
    return lgb.LGBMClassifier(n_estimators=200, learning_rate=.05, num_leaves=15, min_child_samples=100, subsample=.8, subsample_freq=1, colsample_bytree=.8, reg_lambda=5, random_state=seed, n_jobs=1, verbose=-1).fit(np.vstack(X), np.concatenate(y), sample_weight=np.concatenate(w) * 1e3)
def score(model, m):
    P = candidates(m); return (list(P), model.predict_proba(pair_features(m, P))[:, 1]) if P else ([], np.zeros(0))
def cluster(n, pairs, p, th, vote=0.):
    """greedy agglomeration: strongest links first; two groups join only if the mean score of the scored pairs between them is at least vote"""
    if not len(pairs): return np.arange(n)
    if vote <= 0: k = np.where(p >= th)[0]; return co._comp(n, [pairs[q][0] for q in k], [pairs[q][1] for q in k]) if len(k) else np.arange(n)
    g = list(range(n)); mem = {i: [i] for i in range(n)}; W = collections.defaultdict(dict)
    for (i, j), s in zip(pairs, p): W[i][j] = (s, 1); W[j][i] = (s, 1)
    for q in np.argsort(-p, kind='stable'):
        if p[q] < th: break
        a, b = g[pairs[q][0]], g[pairs[q][1]]
        if a == b: continue
        s, c = W[a][b]
        if s / c < vote: continue
        if len(mem[a]) < len(mem[b]): a, b = b, a
        for x in mem[b]: g[x] = a
        mem[a] += mem.pop(b)
        for o, (s, c) in W.pop(b).items():
            W[o].pop(b, None)
            if o == a: continue
            s0, c0 = W[a].get(o, (0, 0)); W[a][o] = W[o][a] = (s0 + s, c0 + c)
    return np.array(g)
