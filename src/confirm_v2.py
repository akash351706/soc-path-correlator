"""One confirmation run of the frozen linker and ranking model on EVTX-ATTACK-SAMPLES, which played no part in development."""
import sys, pickle, json, collections, numpy as np, pandas as pd, lightgbm as lgb
from scipy.stats import wilcoxon, kendalltau
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
import correlate as co, linker as lk
Z = json.load(open('../results/v2_frozen_settings.json')); M = lgb.Booster(model_file='../results/linker_v2.txt')
class W:  # booster with the classifier interface
    def predict_proba(s, X): p = M.predict(X); return np.stack([1 - p, p], 1)
wm = W(); (th, v, _), (hg, *_), (a, b, c) = Z['learned'], Z['host_time'], Z['hybrid']
METH = {'Learned linker (proposed)': lambda m: lk.cluster(len(m), *lk.score(wm, m), th, v), 'Additive graph (version 1)': lambda m: co.weighted(m, a, 300, rarity=False, wh=b, tau_h=c), 'Host + time gap': lambda m: co.host_time(m, hg), 'Any shared process or logon': co.entity_any}
OR = {r['name']: r for r in pickle.load(open('../results/alerts.pkl', 'rb'))}; EV = {r['name']: r for r in pickle.load(open('../results/alerts_evtx.pkl', 'rb'))}
REC = {k: co.prepare(r) for k, r in {**OR, **EV}.items()}; AT = sorted(k for k in OR if not k.startswith('apt29') and len(REC[k]) >= 3); EK = sorted(k for k in EV if len(REC[k]) >= 3)
def mix(names, K, r, win):
    o = []
    for i, n in enumerate(r.choice(names, K, replace=False)):
        al = REC[n]; sh = r.uniform(0, win) - al[0]['t']; o += [dict(a, t=a['t'] + sh, y=i) for a in al]
    return sorted(o, key=lambda a: a['t'])
WIN = (120, 300, 900, 1800, 3600, 7200); S = dict(evtx_files=len(EV), evtx_with_alert=sum(len(r['alerts']) > 0 for r in EV.values()), evtx_used=len(EK), evtx_alerts=int(sum(len(REC[k]) for k in EK)), settings=Z); rows = []
for w in WIN:
    for s in range(100):
        q = mix(EK, 8, np.random.default_rng(777000 + w * 100 + s), w); y = [x['y'] for x in q]
        for n, f in METH.items(): rows.append(dict(window=w, seed=s, method=n, **co.pairs(y, f(q))))
D = pd.DataFrame(rows); D.to_csv('../results/confirm_correlation.csv', index=False); S['F1'] = D.pivot_table(index='method', columns='window', values='F1').to_dict(); S['mean'] = D.groupby('method')[['precision', 'recall', 'F1', 'ARI', 'incidents']].mean().to_dict('index')
# uncertainty over files: resample the pool of activities, not the streams
bd = collections.defaultdict(list)
for i in range(300):
    r = np.random.default_rng(5000 + i); pool = sorted(set(r.choice(EK, len(EK)))); t = collections.defaultdict(list)
    for w in WIN:
        for _ in range(2):
            q = mix(pool, 8, r, w); y = [x['y'] for x in q]
            for n, f in METH.items(): t[n].append(co.pairs(y, f(q))['F1'])
    for n in METH: bd[n].append(np.mean(t[n]))
p = 'Learned linker (proposed)'; S['pool_bootstrap'] = {n: dict(diff=float(np.mean(np.array(bd[p]) - bd[n])), ci=[float(x) for x in np.quantile(np.array(bd[p]) - bd[n], [.025, .975])]) for n in METH if n != p}
# ---- ranking: models trained on the old recordings, incidents formed by the frozen linker
src = open('experiment.py').read(); ns = dict(np=np); exec(src[src.index('FE = ['):src.index('def incidents')], ns); feats, FE = ns['feats'], ns['FE']
TAC = {'defense-evasion': {'defense-evasion', 'stealth', 'defense-impairment'}}; df = collections.Counter(x for n in AT for x in {a['rule'] for a in REC[n]}); N = len(AT) + 1
def inc(q, lab):
    g = METH[p](q); X, y = [], []
    for u in np.unique(g): al = [q[i] for i in np.where(g == u)[0]]; X.append(feats(al, df, N)); y.append(int(any(lab(a) for a in al)))
    return np.array(X), np.array(y)
told = lambda a: any(t.split('.')[0] in OR[a['rec']]['meta'].get('tech', []) for t in a['tech'])
def tnew(a): t = EV[a['rec']]['meta']['tactic']; return bool(set(a['tactic']) & TAC.get(t, {t}))
Q = [inc(mix(AT, 8, np.random.default_rng(60000 + s), 1800), told) for s in range(80)]; X = np.vstack([q[0] for q in Q]); Y = np.concatenate([q[1] for q in Q]); L = make_pipeline(StandardScaler(), LogisticRegression(C=.5, max_iter=500)).fit(X, Y)
B = lgb.LGBMClassifier(n_estimators=150, learning_rate=.05, num_leaves=8, min_child_samples=20, subsample=.8, subsample_freq=1, random_state=7, verbose=-1, n_jobs=1).fit(X, Y); ER = [k for k in EK if EV[k]['meta']['tactic'] not in ('other', 'automatedtestingtools') and '/' in k]; pr = []
for s in range(200):
    x, y = inc(mix(ER, 8, np.random.default_rng(888000 + s), 1800), tnew)
    if not 0 < y.sum() < len(y): continue
    sc = {'Random order': None, 'Maximum severity': x[:, 0], 'Alert count': x[:, 2], 'Severity sum': x[:, 1] * x[:, 2], 'Boosted trees': B.predict_proba(x)[:, 1], 'Logistic model': L.decision_function(x)}; r = np.random.default_rng(s)
    for n, z in sc.items():
        e = []
        for _ in range(20): o = np.lexsort((r.random(len(y)), -(z if z is not None else np.zeros(len(y))))); u = y[o]; e.append(((np.cumsum(u) / np.arange(1, len(u) + 1) * u).sum() / u.sum(), u[:5].mean()))
        pr.append(dict(seed=s, method=n, AP=np.mean([i[0] for i in e]), P5=np.mean([i[1] for i in e]), base=y.mean(), n=len(y)))
A = pd.DataFrame(pr); A.to_csv('../results/confirm_ranking.csv', index=False); S['ranking'] = A.groupby('method')[['AP', 'P5']].mean().to_dict('index'); S['ranking_base'] = dict(files=len(ER), streams=int(A.seed.nunique()), positive=float(A.base.mean()), incidents=float(A.n.mean())); PV = A.pivot(index='seed', columns='method', values='AP'); S['ranking_p'] = {n: float(wilcoxon(PV['Logistic model'], PV[n]).pvalue) for n in PV if n != 'Logistic model'}
# ---- APT29 with the frozen linker
for d in (1, 2):
    al = REC[f'apt29_day{d}']; al = sorted(al, key=lambda x: x['t']); g = METH[p](al); z = np.array([feats([al[i] for i in np.where(g == u)[0]], df, N) for u in np.unique(g)]); S[f'apt29_day{d}'] = dict(alerts=len(al), incidents=len(z), sizes=sorted(np.bincount(np.unique(g, return_inverse=True)[1]).tolist(), reverse=True)[:8], hosts_in_largest=len({al[i]['host'] for i in np.where(g == collections.Counter(g.tolist()).most_common(1)[0][0])[0]}))
json.dump(S, open('../results/confirm_summary.json', 'w'), indent=1); print(pd.DataFrame(S['F1']).round(3)); print(pd.DataFrame(S['mean']).T.round(3)); print({k: S[k] for k in ('evtx_files', 'evtx_with_alert', 'evtx_used', 'evtx_alerts', 'pool_bootstrap', 'ranking', 'ranking_base', 'ranking_p', 'apt29_day1', 'apt29_day2')})
