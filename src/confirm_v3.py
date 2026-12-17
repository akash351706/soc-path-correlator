"""usage: confirm_v3.py freeze | run. freeze trains the final linker on both development collections and writes it. run scores the third collection once."""
import sys, pickle, json, collections, numpy as np, pandas as pd, lightgbm as lgb
from scipy.stats import wilcoxon
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
import correlate as co, linker as lk, develop_v3 as d3
from develop_v3 import O, E, WIN, mix
TH, VOTE = .2, .3; COLS = d3.SETS['all']; FM = '../results/linker_v3.txt'
if sys.argv[1] == 'freeze':
    r = np.random.default_rng(2026); st = [mix(D, sorted(D), 8, r, w) for D in (O, E) for w in WIN for _ in range(16)]; d3.train(st, COLS).booster_.save_model(FM); sys.exit()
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
RAW = {r['name']: r for r in pickle.load(open('../results/alerts_mitre.pkl', 'rb'))}; ALL = {k: co.prepare(r) for k, r in RAW.items()}; P = 'Learned linker, version 3 (proposed)'; S = dict(files=len(RAW), with_alert=sum(len(v) > 0 for v in ALL.values()), settings=[TH, VOTE])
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
# a first plan needed three alerts per activity; only 13 files have them, so the limit was lowered to two before anything was scored
M2 = {k: v for k, v in ALL.items() if len(v) >= 2}; M1 = {k: v for k, v in ALL.items() if v}; M3 = M2
D = pd.concat([study(M2, 8, 'main'), study(M2, 16, 'dense'), study(M1, 30, 'with_singletons')]); D.to_csv('../results/confirm3_correlation.csv', index=False)
src = open('experiment.py').read(); ns = dict(np=np); exec(src[src.index('FE = ['):src.index('def incidents')], ns); feats = ns['feats']; TAC = {'defense-evasion': {'defense-evasion', 'stealth', 'defense-impairment'}}
df = collections.Counter(x for Q in (O, E) for al in Q.values() for x in {i['rule'] for i in al}); N = len(O) + len(E) + 1; OR = {r['name']: r for r in pickle.load(open('../results/alerts.pkl', 'rb'))}; EV = {r['name']: r for r in pickle.load(open('../results/alerts_evtx.pkl', 'rb'))}
tec = lambda R: lambda a: any(t.split('.')[0] in R[a['rec']]['meta'].get('tech', []) for t in a['tech'])
def tacm(R): return lambda a: bool(set(a['tactic']) & TAC.get(R[a['rec']]['meta']['tactic'], {R[a['rec']]['meta']['tactic']}))
def inc(q, lab):
    g = METH[P](q); X, y = [], []
    for u in np.unique(g): al = [q[i] for i in np.where(g == u)[0]]; X.append(feats(al, df, N)); y.append(int(any(lab(i) for i in al)))
    return np.array(X), np.array(y)
EK = [k for k in sorted(E) if EV[k]['meta']['tactic'] not in ('other', 'automatedtestingtools') and '/' in k]; Q = [inc(mix(O, sorted(O), 8, np.random.default_rng(60000 + s), 1800), tec(OR)) for s in range(60)] + [inc(mix(E, EK, 8, np.random.default_rng(61000 + s), 1800), tacm(EV)) for s in range(60)]
X, Y = np.vstack([q[0] for q in Q]), np.concatenate([q[1] for q in Q]); L = make_pipeline(StandardScaler(), LogisticRegression(C=.5, max_iter=500)).fit(X, Y); B = lgb.LGBMClassifier(n_estimators=150, learning_rate=.05, num_leaves=8, min_child_samples=20, subsample=.8, subsample_freq=1, random_state=7, verbose=-1, n_jobs=1).fit(X, Y)
for tag, lab, K in (('ranking_tactic', tacm(RAW), [k for k in sorted(M3) if RAW[k]['meta']['tactic'] != 'other']), ('ranking_technique', tec(RAW), [k for k in sorted(M3) if RAW[k]['meta']['tech']])):
    pr = []
    for s in range(200):
        x, y = inc(mix(M3, K, 8, np.random.default_rng(700000 + s), 1800), lab)
        if not 0 < y.sum() < len(y): continue
        sc = {'Random order': np.zeros(len(y)), 'Maximum severity': x[:, 0], 'Alert count': x[:, 2], 'Severity sum': x[:, 1] * x[:, 2], 'Boosted trees': B.predict_proba(x)[:, 1], 'Logistic model': L.decision_function(x)}; r = np.random.default_rng(s)
        for n, z in sc.items():
            e = []
            for _ in range(20): u = y[np.lexsort((r.random(len(y)), -z))]; e.append(((np.cumsum(u) / np.arange(1, len(u) + 1) * u).sum() / u.sum(), u[:5].mean()))
            pr.append(dict(seed=s, method=n, AP=np.mean([i[0] for i in e]), P5=np.mean([i[1] for i in e]), base=y.mean(), n=len(y)))
    A = pd.DataFrame(pr); V = A.pivot(index='seed', columns='method', values='AP'); S[tag] = dict(files=len(K), streams=int(A.seed.nunique()), positive=float(A.base.mean()), incidents=float(A.n.mean()), table=A.groupby('method')[['AP', 'P5']].mean().to_dict('index'), p_vs_severity_sum=float(wilcoxon(V['Logistic model'], V['Severity sum']).pvalue)); A.to_csv(f'../results/confirm3_{tag}.csv', index=False)
json.dump(S, open('../results/confirm3_summary.json', 'w'), indent=1)
