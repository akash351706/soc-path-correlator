"""Development of the learned linker by 5-fold cross-validation over the 90 Security-Datasets recordings. The EVTX set is not read here."""
import sys, pickle, json, numpy as np, itertools, pandas as pd
import correlate as co, linker as lk
REC = {r['name']: co.prepare(r) for r in pickle.load(open('../results/alerts.pkl', 'rb'))}; AT = sorted(k for k in REC if not k.startswith('apt29') and len(REC[k]) >= 3)
def mix(names, K, r, win):
    o = []
    for i, n in enumerate(r.choice(names, K, replace=False)):
        al = REC[n]; sh = r.uniform(0, win) - al[0]['t']; o += [dict(a, t=a['t'] + sh, y=i) for a in al]
    return sorted(o, key=lambda a: a['t'])
WIN = (120, 300, 900, 1800, 3600, 7200); rng = np.random.default_rng(42); fold = np.array_split(rng.permutation(AT), 5); grid = list(itertools.product((.3, .4, .5, .6, .7, .8), (0, .2, .3, .4, .5))); rows = []; hy = list(itertools.product((.1, .2, .3, .5, .8), (.3, .6, 1.), (60, 120, 300)))
for k in range(5):
    te = list(fold[k]); tr = [x for j in range(5) if j != k for x in fold[j]]; r = np.random.default_rng(100 + k); m = lk.fit([mix(tr, 8, r, w) for w in WIN for _ in range(12)])
    for w in WIN:
        for s in range(8):
            q = mix(te, 8, np.random.default_rng(10000 * k + w * 10 + s), w); y = [a['y'] for a in q]; pa, p = lk.score(m, q)
            for th, v in grid: rows.append(('learned', th, v, 0, w, k, co.pairs(y, lk.cluster(len(q), pa, p, th, v))['F1']))
            for g in (15, 30, 60, 120, 300, 900): rows.append(('host_time', g, 0, 0, w, k, co.pairs(y, co.host_time(q, g))['F1']))
            for th, wh, h in hy: rows.append(('hybrid', th, wh, h, w, k, co.pairs(y, co.weighted(q, th, 300, rarity=False, wh=wh, tau_h=h))['F1']))
D = pd.DataFrame(rows, columns='method a b c window fold F1'.split()); g = D.groupby(['method', 'a', 'b', 'c']).F1.mean(); B = {m: g[m].idxmax() for m in ('learned', 'host_time', 'hybrid')}
print({m: (tuple(float(x) for x in B[m]), round(float(g[m].max()), 4)) for m in B}); print(pd.DataFrame({m: D[(D.method == m) & (D.a == B[m][0]) & (D.b == B[m][1]) & (D.c == B[m][2])].groupby('window').F1.mean() for m in B}).round(3))
r = np.random.default_rng(999); final = lk.fit([mix(AT, 8, r, w) for w in WIN for _ in range(20)]); final.booster_.save_model('../results/linker_v2.txt')
json.dump({m: [float(x) for x in B[m]] for m in B}, open('../results/v2_frozen_settings.json', 'w')); print(sorted(zip(final.booster_.feature_importance('gain').round(), lk.F), reverse=True)[:8])
