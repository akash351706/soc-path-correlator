"""Third unseen collection (Splunk attack_data): one scoring run of the frozen linkers and baselines, as for the second collection.
Nothing was tuned on this collection; extract_splunk.py, this file and rank4 were hashed in v4_frozen_before_splunk.sha256 before the run.
usage: confirm4.py"""
import sys, pickle, json, collections, numpy as np, pandas as pd, lightgbm as lgb
from scipy.stats import wilcoxon
import correlate as co, linker as lk, develop_v3 as d3
from develop_v3 import O, E, WIN, mix
TH, VOTE = .2, .3; FM = '../results/linker_v3.txt'
class W:
    def __init__(s, f): s.m = lgb.Booster(model_file=f)
    def predict_proba(s, X): p = s.m.predict(X); return np.stack([1 - p, p], 1)
w3, w2 = W(FM), W('../results/linker_v2.txt'); Z = json.load(open('../results/v2_frozen_settings.json')); (t2, v2, _), (hg, *_), (a, b, c) = Z['learned'], Z['host_time'], Z['hybrid']
def union(m, g=60):
    x, y = co.entity_any(m), co.host_time(m, g); n = len(m); i, j = [], []
    for lab in (x, y):
        first = {}
        for k in range(n): i.append(first.setdefault(lab[k], k)); j.append(k)
    return co._comp(n, i, j)
METH = {'Learned linker, version 3 (proposed)': lambda m: lk.cluster(len(m), *lk.score(w3, m), TH, VOTE), 'Learned linker, version 2': lambda m: lk.cluster(len(m), *lk.score(w2, m), t2, v2), 'Additive graph (version 1)': lambda m: co.weighted(m, a, 300, rarity=False, wh=b, tau_h=c), 'Host + time gap': lambda m: co.host_time(m, hg), 'Any shared process or logon': co.entity_any, 'Shared entity or host + time gap': union}
RAW = {r['name']: r for r in pickle.load(open('../results/alerts_splunk.pkl', 'rb'))}; ALL = {k: co.prepare(r) for k, r in RAW.items()}; P = 'Learned linker, version 2'; S = dict(files=len(RAW), with_alert=sum(len(v) > 0 for v in ALL.values()), settings=[TH, VOTE])
def study(M, K, tag, reps=100, boot=300):
    k = sorted(M); rows = []
    for w in WIN:
        for s in range(reps):
            q = mix(M, k, K, np.random.default_rng(9_000_000 + 1000 * K + w * 100 + s), w); y = [x['y'] for x in q]
            for n, f in METH.items(): rows.append(dict(setting=tag, window=w, seed=s, method=n, **co.pairs(y, f(q))))
    D = pd.DataFrame(rows); bd = collections.defaultdict(list)
    for i in range(boot):
        r = np.random.default_rng(95_000 + i); pool = sorted(set(r.choice(k, len(k)))); t = collections.defaultdict(list)
        for w in WIN:
            q = mix(M, pool, min(K, len(pool)), r, w); y = [x['y'] for x in q]
            for n, f in METH.items(): t[n].append(co.pairs(y, f(q))['F1'])
        for n in METH: bd[n].append(np.mean(t[n]))
    S[tag] = dict(activities=len(k), alerts=int(sum(map(len, M.values()))), mean=D.groupby('method')[['precision', 'recall', 'F1', 'ARI', 'incidents']].mean().to_dict('index'), window=D.pivot_table(index='method', columns='window', values='F1').to_dict('index'), diff={n: dict(diff=float(np.mean(np.array(bd[P]) - bd[n])), ci=[float(x) for x in np.quantile(np.array(bd[P]) - bd[n], [.025, .975])]) for n in METH if n != P}); return D
M2 = {k: v for k, v in ALL.items() if len(v) >= 2}; M1 = {k: v for k, v in ALL.items() if v}
D = pd.concat([study(M2, 8, 'main'), study(M2, 16, 'dense'), study(M1, 30, 'with_singletons')]); D.to_csv('../results/confirm4_correlation.csv', index=False)
json.dump(S, open('../results/confirm4_summary.json', 'w'), indent=1)
for k in ('main', 'dense', 'with_singletons'): print(k, S[k]['activities'], S[k]['alerts'], {n: round(v['F1'], 3) for n, v in S[k]['mean'].items()}, {n: [round(v['diff'], 3)] + [round(c, 3) for c in v['ci']] for n, v in S[k]['diff'].items()})
