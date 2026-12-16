"""Cross-validated figures for the learned linker and the ranking models (Security-Datasets), and APT29 reconstruction with the frozen linker.
All models are trained inside each fold. Nothing here feeds back into the frozen files."""
import sys, re, pickle, json, collections, numpy as np, pandas as pd, lightgbm as lgb
from scipy.stats import kendalltau
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
import correlate as co, linker as lk
Z = json.load(open('../results/v2_frozen_settings.json')); (th, v, _), (hg, *_), (a, b, c) = Z['learned'], Z['host_time'], Z['hybrid']; src = open('experiment.py').read(); ns = dict(np=np); exec(src[src.index('FE = ['):src.index('def incidents')], ns); exec(src[src.index('OLD = {'):src.index('xl = pd.read_excel')], ns); feats, FE, OLD = ns['feats'], ns['FE'], ns['OLD']
OR = {r['name']: r for r in pickle.load(open('../results/alerts.pkl', 'rb'))}; REC = {k: co.prepare(r) for k, r in OR.items()}; AT = sorted(k for k in REC if not k.startswith('apt29') and len(REC[k]) >= 3)
def mix(names, K, r, win):
    o = []
    for i, n in enumerate(r.choice(names, K, replace=False)):
        al = REC[n]; sh = r.uniform(0, win) - al[0]['t']; o += [dict(x, t=x['t'] + sh, y=i) for x in al]
    return sorted(o, key=lambda x: x['t'])
WIN = (120, 300, 900, 1800, 3600, 7200); rng = np.random.default_rng(42); fold = np.array_split(rng.permutation(AT), 5); rows, pr, sh, cf, FL = [], [], [], [], []
told = lambda x: any(t.split('.')[0] in OR[x['rec']]['meta'].get('tech', []) for t in x['tech'])
def inc(q, mdl, df, N):
    g = lk.cluster(len(q), *lk.score(mdl, q), th, v); X, y = [], []
    for u in np.unique(g): al = [q[i] for i in np.where(g == u)[0]]; X.append(feats(al, df, N)); y.append(int(any(told(x) for x in al)))
    return np.array(X), np.array(y)
for k in range(5):
    te = list(fold[k]); tr = [x for j in range(5) if j != k for x in fold[j]]; r = np.random.default_rng(100 + k); m = lk.fit([mix(tr, 8, r, w) for w in WIN for _ in range(12)])
    ME = {'Learned linker (proposed)': lambda q: lk.cluster(len(q), *lk.score(m, q), th, v), 'Linker without host features': None, 'Additive graph (version 1)': lambda q: co.weighted(q, a, 300, rarity=False, wh=b, tau_h=c), 'Host + time gap': lambda q: co.host_time(q, hg), 'Any shared process or logon': co.entity_any}; ME.pop('Linker without host features')
    for w in WIN:
        for s in range(20):
            q = mix(te, 8, np.random.default_rng(4000000 + 10000 * k + w * 10 + s), w); y = [x['y'] for x in q]
            for n, f in ME.items(): rows.append(dict(fold=k, window=w, seed=s, method=n, **co.pairs(y, f(q))))
    df = collections.Counter(x for n in tr for x in {z['rule'] for z in REC[n]}); N = len(tr) + 1; Q = [inc(mix(tr, 8, np.random.default_rng(50000 + 100 * k + s), 1800), m, df, N) for s in range(40)]; X = np.vstack([q[0] for q in Q]); Y = np.concatenate([q[1] for q in Q])
    G = lgb.LGBMClassifier(n_estimators=150, learning_rate=.05, num_leaves=8, min_child_samples=20, subsample=.8, subsample_freq=1, random_state=7, verbose=-1, n_jobs=1).fit(X, Y); L = make_pipeline(StandardScaler(), LogisticRegression(C=.5, max_iter=500)).fit(X, Y); sh.append(np.abs(G.predict(X, pred_contrib=True)[:, :-1]).mean(0)); cf.append(L[-1].coef_[0])
    for s in range(40):
        x, y = inc(mix(te, 8, np.random.default_rng(90000 + 100 * k + s), 1800), m, df, N)
        if not 0 < y.sum() < len(y): continue
        rr = np.random.default_rng(s)
        for n, z in {'Random order': np.zeros(len(y)), 'Maximum severity': x[:, 0], 'Alert count': x[:, 2], 'Severity sum': x[:, 1] * x[:, 2], 'Boosted trees': G.predict_proba(x)[:, 1], 'Logistic model': L.decision_function(x)}.items():
            e = []
            for _ in range(20): u = y[np.lexsort((rr.random(len(y)), -z))]; e.append(((np.cumsum(u) / np.arange(1, len(u) + 1) * u).sum() / u.sum(), u[:5].mean()))
            pr.append(dict(fold=k, seed=s, method=n, AP=np.mean([i[0] for i in e]), P5=np.mean([i[1] for i in e]), base=y.mean()))
D = pd.DataFrame(rows); D.to_csv('../results/cv_correlation.csv', index=False); A = pd.DataFrame(pr); A.to_csv('../results/cv_ranking.csv', index=False); O = dict(F1=D.pivot_table(index='method', columns='window', values='F1').to_dict(), mean=D.groupby('method')[['precision', 'recall', 'F1', 'ARI', 'incidents']].mean().to_dict('index'), by_fold=D.pivot_table(index='method', columns='fold', values='F1').round(4).to_dict('index'), ranking=A.groupby('method')[['AP', 'P5']].mean().to_dict('index'), ranking_by_fold=A.pivot_table(index='method', columns='fold', values='AP').round(4).to_dict('index'), base=float(A.base.mean()))
pd.DataFrame(dict(feature=FE, shap=np.mean(sh, 0), shap_sd=np.std(sh, 0), coef=np.mean(cf, 0), coef_sd=np.std(cf, 0))).sort_values('shap', ascending=False).to_csv('../results/cv_explanations.csv', index=False)
B = lgb.Booster(model_file='../results/linker_v2.txt')
class W:
    def predict_proba(s, X): p = B.predict(X); return np.stack([1 - p, p], 1)
df = collections.Counter(x for n in AT for x in {z['rule'] for z in REC[n]}); N = len(AT) + 1; Q = [inc(mix(AT, 8, np.random.default_rng(60000 + s), 1800), W(), df, N) for s in range(80)]; L = make_pipeline(StandardScaler(), LogisticRegression(C=.5, max_iter=500)).fit(np.vstack([q[0] for q in Q]), np.concatenate([q[1] for q in Q])); xl = pd.read_excel((sys.argv[1] if len(sys.argv) > 1 else '../data') + '/Security-Datasets/datasets/compound/apt29/emulationplans/apt29.xlsx', sheet_name=None); base = lambda x: {t.split('.')[0] for t in x['tech']}
for day in (1, 2):
    plan = []
    for _, q in xl[f'day{day}'].iterrows():
        if str(q['Step']) in ('0', 'nan'): continue
        t = {OLD.get(x, x) for x in re.findall(r'T1\d{3}', str(q['Description']))}
        if not t: continue
        if plan and plan[-1][0] == str(q['Step']).strip(): plan[-1][1].update(t)
        else: plan.append((str(q['Step']).strip(), t))
    al = sorted(REC[f'apt29_day{day}'], key=lambda x: x['t']); g = lk.cluster(len(al), *lk.score(W(), al), th, v); gs = [np.where(g == u)[0] for u in np.unique(g)]; s = L.decision_function(np.array([feats([al[i] for i in ix], df, N) for ix in gs])); o = np.argsort(-s, kind='stable'); allt = {t for _, q in plan for t in q}; seen = {t for x in al for t in base(x)} & allt; cum, cv = set(), []
    for rk, u in enumerate(o, 1): cum |= {t for i in gs[u] for t in base(al[i])}; cv.append((rk, len(gs[u]), len(cum & allt) / len(allt), len({al[i]['host'] for i in gs[u]})))
    pd.DataFrame(cv, columns=['rank', 'alerts', 'coverage', 'hosts']).to_csv(f'../results/v2_apt29_day{day}_curve.csv', index=False); O[f'apt29_day{day}'] = dict(alerts=len(al), incidents=len(gs), largest=max(map(len, gs)), detected=len(seen), plan=len(allt), incidents_for_all=next(r for r, _, q, _ in cv if abs(q - len(seen) / len(allt)) < 1e-9), incidents_for_90=next(r for r, _, q, _ in cv if q >= .9 * len(seen) / len(allt)))
json.dump(O, open('../results/cv_summary.json', 'w'), indent=1); print(pd.DataFrame(O['F1']).round(3)); print(pd.DataFrame(O['mean']).T.round(3)); print(pd.DataFrame(O['by_fold']).T); print(pd.DataFrame(O['ranking']).T.round(3)); print(pd.DataFrame(O['ranking_by_fold']).T); print(O['base'], O['apt29_day1'], O['apt29_day2']); print(open('../results/cv_explanations.csv').read())
