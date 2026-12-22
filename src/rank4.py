"""Incident ranking, fourth attempt. usage: rank4.py develop | confirm
develop: on the three collections already used (Security-Datasets, EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack) compare simple, fixed rules
and a logistic model, with incidents formed by the frozen version-2 linker. The rule with the best mean average precision over the three
collections is written to rank4_frozen.json. confirm: the frozen choice and all candidates, scored once on the Splunk collection."""
import sys, pickle, json, collections, numpy as np, pandas as pd, lightgbm as lgb
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from scipy.stats import wilcoxon
import correlate as co, linker as lk
from develop_v3 import O, E, mix
MODE = sys.argv[1]; Z = json.load(open('../results/v2_frozen_settings.json')); t2, v2, _ = Z['learned']; M2 = lgb.Booster(model_file='../results/linker_v2.txt')
class Wb:
    def predict_proba(s, X): p = M2.predict(X); return np.stack([1 - p, p], 1)
link = lambda m: lk.cluster(len(m), *lk.score(Wb(), m), t2, v2)
src = open('experiment.py').read(); ns = dict(np=np); exec(src[src.index('FE = ['):src.index('def incidents')], ns); feats, FE = ns['feats'], ns['FE']
rd = lambda f: {r['name']: r for r in pickle.load(open('../results/' + f, 'rb'))}
OR, EV, MI = rd('alerts.pkl'), rd('alerts_evtx.pkl'), rd('alerts_mitre.pkl'); MIa = {k: co.prepare(r) for k, r in MI.items()}; MIa = {k: v for k, v in MIa.items() if len(v) >= 2}
TAC = {'defense-evasion': {'defense-evasion', 'stealth', 'defense-impairment'}}
tec = lambda R: lambda a: any(t.split('.')[0] in R[a['rec']]['meta'].get('tech', []) for t in a['tech'])
tacm = lambda R: lambda a: bool(set(a['tactic']) & TAC.get(R[a['rec']]['meta']['tactic'], {R[a['rec']]['meta']['tactic']}))
df = collections.Counter(x for Q in (O, E) for al in Q.values() for x in {i['rule'] for i in al}); N = len(O) + len(E) + 1
F = {n: i for i, n in enumerate(FE)}
RULES = {'Random order': lambda x: np.zeros(len(x)), 'Severity sum': lambda x: x[:, 1] * x[:, 2], 'Alert count': lambda x: x[:, 2],
         'Distinct techniques': lambda x: x[:, F['n_techniques']] + .01 * x[:, F['max_level']], 'Distinct tactics': lambda x: x[:, F['n_tactics']] + .01 * x[:, F['max_level']],
         'Rarest rule': lambda x: x[:, F['rule_rarity']], 'Distinct rules': lambda x: x[:, F['n_rules']] + .01 * x[:, F['max_level']]}
def inc(q, lab):
    g = link(q); X, y = [], []
    for u in np.unique(g): al = [q[i] for i in np.where(g == u)[0]]; X.append(feats(al, df, N)); y.append(int(any(lab(i) for i in al)))
    return np.array(X, float), np.array(y)
def ap(y, z, r):
    e = []
    for _ in range(20): u = y[np.lexsort((r.random(len(y)), -z))]; e.append((np.cumsum(u) / np.arange(1, len(u) + 1) * u).sum() / u.sum())
    return float(np.mean(e))
def score(D, keys, lab, seed, model=None, reps=150):
    out = []
    for s in range(reps):
        x, y = inc(mix(D, keys, 8, np.random.default_rng(seed + s), 1800), lab)
        if not 0 < y.sum() < len(y): continue
        r = np.random.default_rng(s); row = dict(seed=s, base=y.mean(), n=len(y), **{n: ap(y, f(x), r) for n, f in RULES.items()})
        if model is not None: row['Logistic model'] = ap(y, model.decision_function(x), r)
        out.append(row)
    return pd.DataFrame(out)
SETS = {'Security-Datasets': (O, sorted(O), tec(OR)), 'EVTX-ATTACK-SAMPLES': (E, [k for k in sorted(E) if EV[k]['meta']['tactic'] not in ('other', 'automatedtestingtools') and '/' in k], tacm(EV)),
        'EVTX-to-MITRE-Attack': (MIa, [k for k in sorted(MIa) if MI[k]['meta']['tech']], tec(MI))}
def train():
    X, Y = [], []
    for i, (n, (D, K, lab)) in enumerate(SETS.items()):
        for s in range(40): x, y = inc(mix(D, K, 8, np.random.default_rng(310000 + 1000 * i + s), 1800), lab); X.append(x); Y.append(y)
    return make_pipeline(StandardScaler(), LogisticRegression(C=.5, max_iter=1000)).fit(np.vstack(X), np.concatenate(Y))
if MODE == 'develop':
    res = {}
    for i, (n, (D, K, lab)) in enumerate(SETS.items()):
        A = score(D, K, lab, 400000 + 10000 * i); res[n] = A.drop(columns=['seed', 'base', 'n']).mean().round(4).to_dict(); res[n]['_positive'] = round(float(A.base.mean()), 3); res[n]['_streams'] = len(A)
    T = pd.DataFrame(res).T; print(T.round(3).to_string()); m = T[[c for c in RULES if c != 'Random order']].mean()
    best = m.idxmax(); json.dump(dict(choice=best, mean_ap=m.round(4).to_dict(), per_collection=res), open('../results/rank4_frozen.json', 'w'), indent=1); print('frozen choice:', best)
else:
    fr = json.load(open('../results/rank4_frozen.json')); L = train(); SP = rd('alerts_splunk.pkl'); SPa = {k: co.prepare(r) for k, r in SP.items()}; SPa = {k: v for k, v in SPa.items() if len(v) >= 2}
    A = score(SPa, sorted(SPa), tec(SP), 800000, model=L, reps=200); A.to_csv('../results/rank4_splunk.csv', index=False)
    c = fr['choice']; out = dict(choice=c, streams=len(A), positive=float(A.base.mean()), incidents=float(A.n.mean()), mean_ap=A.drop(columns=['seed', 'base', 'n']).mean().round(4).to_dict(),
                                 choice_vs_random=dict(diff=float((A[c] - A['Random order']).mean()), p=float(wilcoxon(A[c], A['Random order']).pvalue), ci=[float(v) for v in np.quantile([(A[c] - A['Random order']).sample(len(A), replace=True, random_state=i).mean() for i in range(3000)], [.025, .975])]))
    json.dump(out, open('../results/rank4_confirm.json', 'w'), indent=1); print(json.dumps(out, indent=1))
