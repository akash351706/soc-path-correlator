"""usage: experiment.py ALERTS.pkl DATA_ROOT OUT_DIR"""
import sys, pickle, json, re, collections, itertools, warnings, numpy as np, pandas as pd, lightgbm as lgb
from scipy.stats import kendalltau, wilcoxon
from sklearn.metrics import average_precision_score, ndcg_score
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
import correlate as co
warnings.filterwarnings('ignore'); R = pickle.load(open(sys.argv[1], 'rb')); root, out = sys.argv[2:4]; rng = np.random.default_rng(7); S = {}
REC = {r['name']: dict(al=co.prepare(r), tech=set(r['meta'].get('tech', []))) for r in R}
AT = sorted(k for k in REC if not k.startswith('apt29') and len(REC[k]['al']) >= 3); S['recordings_total'] = sum(not k.startswith('apt29') for k in REC); S['recordings_used'] = len(AT); S['alerts_after_dedup'] = int(sum(len(REC[k]['al']) for k in AT))
hit = {k: any(t.split('.')[0] in REC[k]['tech'] for a in REC[k]['al'] for t in a['tech']) for k in AT}; S['recordings_with_labelled_technique_alerted'] = int(sum(hit.values()))
def mix(names, K, r, win=1800):
    """overlay K recordings inside a window of win seconds; the recording an alert came from is the true incident"""
    o = []
    for i, n in enumerate(r.choice(names, K, replace=False)):
        al = REC[n]['al']; sh = r.uniform(0, win) - al[0]['t']
        o += [dict(a, t=a['t'] + sh, y=i) for a in al]
    o.sort(key=lambda a: a['t']); return o
perm = rng.permutation(AT); dev, test = list(perm[:len(AT) // 3]), list(perm[len(AT) // 3:]); S['dev'], S['test'] = len(dev), len(test)
# ---- tuning on development recordings only
WIN = (300, 1800, 7200); D = [mix(dev, 8, rng, w) for w in WIN for _ in range(8)]; dY = [[a['y'] for a in m] for m in D]
F = lambda fn: float(np.mean([co.pairs(y, fn(m))['F1'] for m, y in zip(D, dY)]))
gap = max((F(lambda m: co.host_time(m, g)), g) for g in (15, 30, 60, 120, 300, 900)); gr = max((F(lambda m: co.same_rule(m, g)), g) for g in (15, 30, 60, 120, 300, 900))
G1 = max((F(lambda m: co.weighted(m, th, tau)), th, tau) for th in (.1, .2, .3, .5) for tau in (300, 1800, 3600))
G2 = max((F(lambda m: co.weighted(m, th, G1[2], wh=wh, tau_h=h)), th, wh, h) for th in (.1, .2, .3, .5) for wh in (.3, .6, 1., 1.5) for h in (30, 60, 120, 300))
G3 = max((F(lambda m: co.weighted(m, th, G1[2], wh=wh, tau_h=h, rarity=False)), th, wh, h) for th in (.1, .2, .3, .5, .8) for wh in (.3, .6, 1., 1.5) for h in (30, 60, 120, 300))
S['tuned'] = dict(host_gap=gap, tactic_gap=gr, entity_graph=G1, hybrid_with_rarity=G2, hybrid=G3); TAU = G1[2]
METH = {'Host + time gap': lambda m: co.host_time(m, gap[1]), 'Host + tactic + time gap': lambda m: co.same_rule(m, gr[1]), 'Any shared process or logon': co.entity_any, 'Entity graph, no host term': lambda m: co.weighted(m, G1[1], TAU), 'Hybrid graph (proposed)': lambda m: co.weighted(m, G3[1], TAU, rarity=False, wh=G3[2], tau_h=G3[3]), 'Hybrid graph + rarity weighting': lambda m: co.weighted(m, G2[1], TAU, wh=G2[2], tau_h=G2[3])}
rows = []
for win in (120, 300, 900, 1800, 3600, 7200):
    for s in range(100):
        r = np.random.default_rng(win * 1000 + s); m = mix(test, 8, r, win); y = [a['y'] for a in m]
        for n, fn in METH.items(): rows.append(dict(window=win, seed=s, method=n, alerts=len(m), **co.pairs(y, fn(m))))
C = pd.DataFrame(rows); C.to_csv(out + '/correlation.csv', index=False); p = 'Hybrid graph (proposed)'; S['correlation'] = {w: {n: {c: [float(d[c].mean()), float(d[c].std())] for c in ('precision', 'recall', 'F1', 'ARI', 'incidents')} for n, d in g.groupby('method', sort=False)} for w, g in C.groupby('window')}; S['paired'] = {}
for w, g in C.groupby('window'):
    P = g.pivot(index='seed', columns='method', values='F1'); S['paired'][w] = {c: dict(diff=float((P[p] - P[c]).mean()), wins=int((P[p] > P[c]).sum()), p=float(wilcoxon(P[p], P[c]).pvalue) if (P[p] != P[c]).any() else 1.) for c in P if c != p}
# ---- prioritisation. label: incident holds an alert whose technique is the one the recording's author documented
FE = ['max_level', 'mean_level', 'n_alerts', 'n_rules', 'n_tactics', 'n_techniques', 'n_hosts', 'n_processes', 'n_images', 'duration_min', 'lineage_depth', 'rule_rarity', 'user_context', 'powershell_share']
def feats(al, df, N):
    lv = [a['level'] for a in al]; t = [a['t'] for a in al]
    return [max(lv), np.mean(lv), len(al), len({a['rule'] for a in al}), len({x for a in al for x in a['tactic']}), len({x for a in al for x in a['tech']}), len({a['host'] for a in al}), len({a['guid'] for a in al}), len({a['image'] for a in al}), (max(t) - min(t)) / 60, np.mean([a['depth'] for a in al]), max(np.log(N / df.get(a['rule'], 1)) for a in al), np.mean([any(e[0] == 'u' for e in a['ent']) for a in al]), np.mean([a['eid'] in ('4103', '4104', '800', '400') for a in al])]
def incidents(m, names, df, N):
    c = METH[p](m); X, y, meta = [], [], []
    for q in np.unique(c):
        al = [m[i] for i in np.where(c == q)[0]]; X.append(feats(al, df, N)); y.append(int(any(t.split('.')[0] in REC[a['rec']]['tech'] for a in al for t in a['tech']))); meta.append(al)
    return np.array(X), np.array(y), meta
fold = np.array_split(rng.permutation(AT), 5); pr = []; imp = []; sh = []
for k in range(5):
    te = list(fold[k]); tr = [x for j in range(5) if j != k for x in fold[j]]; df = collections.Counter(a for n in tr for a in {x['rule'] for x in REC[n]['al']}); N = len(tr) + 1
    Q = [incidents(mix(tr, 8, np.random.default_rng(50000 + 100 * k + s)), tr, df, N) for s in range(40)]; X = np.vstack([q[0] for q in Q]); y = np.concatenate([q[1] for q in Q])
    g = lgb.LGBMClassifier(n_estimators=150, learning_rate=.05, num_leaves=8, min_child_samples=20, subsample=.8, subsample_freq=1, random_state=7, verbose=-1, n_jobs=1).fit(X, y); l = make_pipeline(StandardScaler(), LogisticRegression(C=.5, max_iter=500)).fit(X, y)
    for s in range(40):
        Xt, yt, _ = incidents(mix(te, min(8, len(te)), np.random.default_rng(90000 + 100 * k + s)), te, df, N)
        if not 0 < yt.sum() < len(yt): continue
        sc = {'Random order': None, 'Maximum severity': Xt[:, 0], 'Alert count': Xt[:, 2], 'Severity sum': Xt[:, 1] * Xt[:, 2], 'Logistic model': l.decision_function(Xt), 'Gradient boosting + SHAP': g.predict_proba(Xt)[:, 1]}; r = np.random.default_rng(s)
        for n, v in sc.items():
            a = []
            for _ in range(20 if n in ('Random order', 'Maximum severity', 'Alert count') else 1):
                o = np.lexsort((r.random(len(yt)), -(v if v is not None else np.zeros(len(yt))))); z = yt[o]; a.append(((np.cumsum(z) / np.arange(1, len(z) + 1) * z).sum() / z.sum(), z[:5].mean(), z[:10].mean(), (z[:10] / np.log2(np.arange(2, 2 + len(z[:10])))).sum() / (1 / np.log2(np.arange(2, 2 + min(10, z.sum())))).sum()))
            pr.append(dict(fold=k, seed=s, method=n, incidents=len(yt), positive=int(yt.sum()), AP=np.mean([q[0] for q in a]), P5=np.mean([q[1] for q in a]), P10=np.mean([q[2] for q in a]), NDCG10=np.mean([q[3] for q in a])))
    sv = g.predict(X[:2000], pred_contrib=True)[:, :-1]; imp.append(np.abs(sv).mean(0)); sh.append((X[:2000], sv)); S.setdefault('lr_coef', []).append(l[-1].coef_[0].round(3).tolist())
A = pd.DataFrame(pr); A.to_csv(out + '/prioritisation.csv', index=False); S['prioritisation'] = {n: {c: float(d[c].mean()) for c in ('AP', 'P5', 'P10', 'NDCG10')} for n, d in A.groupby('method', sort=False)}; S['prior_base'] = dict(streams=int(A.groupby(['fold', 'seed']).ngroups), incidents=float(A.drop_duplicates(['fold', 'seed']).incidents.mean()), positive_rate=float((A.positive / A.incidents).mean()))
S['prioritisation_by_fold'] = {n: d.groupby('fold').AP.mean().round(4).tolist() for n, d in A.groupby('method', sort=False)}; np.savez_compressed(out + '/shap_fold0.npz', X=sh[0][0], S=sh[0][1], names=FE)
pd.DataFrame({'feature': FE, 'mean_abs_shap': np.mean(imp, 0), 'sd_over_folds': np.std(imp, 0)}).sort_values('mean_abs_shap', ascending=False).to_csv(out + '/shap_importance.csv', index=False)
# ---- APT29 emulation: technique coverage and step order against the published plan
OLD = {'T1086': 'T1059', 'T1064': 'T1059', 'T1059': 'T1059', 'T1060': 'T1547', 'T1050': 'T1543', 'T1035': 'T1569', 'T1077': 'T1021', 'T1028': 'T1021', 'T1076': 'T1021', 'T1088': 'T1548', 'T1122': 'T1546', 'T1084': 'T1546', 'T1081': 'T1552', 'T1145': 'T1552', 'T1107': 'T1070', 'T1099': 'T1070', 'T1045': 'T1027', 'T1002': 'T1560', 'T1022': 'T1560', 'T1063': 'T1518', 'T1002': 'T1560', 'T1043': 'T1571', 'T1065': 'T1571', 'T1032': 'T1573', 'T1024': 'T1573', 'T1193': 'T1566', 'T1178': 'T1134', 'T1097': 'T1550', 'T1096': 'T1564', 'T1158': 'T1564', 'T1136': 'T1136', 'T1089': 'T1562', 'T1094': 'T1095', 'T1056': 'T1056', 'T1503': 'T1555', 'T1214': 'T1552', 'T1170': 'T1218', 'T1085': 'T1218', 'T1101': 'T1547', 'T1492': 'T1565', 'T1130': 'T1553', 'T1116': 'T1553', 'T1188': 'T1090', 'T1500': 'T1027', 'T1223': 'T1218', 'T1126': 'T1070', 'T1191': 'T1218', 'T1483': 'T1568', 'T1502': 'T1134', 'T1004': 'T1547', 'T1075': 'T1550', 'T1192': 'T1566', 'T1023': 'T1547', 'T1009': 'T1027', 'T1038': 'T1574', 'T1073': 'T1574', 'T1183': 'T1546'}
xl = pd.read_excel(root + '/Security-Datasets/datasets/compound/apt29/emulationplans/apt29.xlsx', sheet_name=None); full = None; steps = []
df = collections.Counter(a for n in AT for a in {x['rule'] for x in REC[n]['al']}); N = len(AT) + 1
Q = [incidents(mix(AT, 8, np.random.default_rng(70000 + s)), AT, df, N) for s in range(60)]; g = lgb.LGBMClassifier(n_estimators=150, learning_rate=.05, num_leaves=8, min_child_samples=20, subsample=.8, subsample_freq=1, random_state=7, verbose=-1, n_jobs=1).fit(np.vstack([q[0] for q in Q]), np.concatenate([q[1] for q in Q]))
for day in (1, 2):
    pl = xl[f'day{day}']; plan = []
    for _, r in pl.iterrows():
        if str(r['Step']) in ('0', 'nan'): continue
        t = {OLD.get(x, x) for x in re.findall(r'T1\d{3}', str(r['Description']))}
        if not t: continue
        if plan and plan[-1][0] == str(r['Step']).strip(): plan[-1][1].update(t)
        else: plan.append((str(r['Step']).strip(), t))
    al = REC[f'apt29_day{day}']['al']; c = METH[p](al); X = []; gs = []
    for q in np.unique(c): ix = np.where(c == q)[0]; gs.append(ix); X.append(feats([al[i] for i in ix], df, N))
    s = g.predict_proba(np.array(X))[:, 1]; order = np.argsort(-s, kind='stable'); allt = {t for _, v in plan for t in v}; base = lambda a: {x.split('.')[0] for x in a['tech']}; seen = {t for a in al for t in base(a)}
    ours = {}; cum = set(); nal = 0; curve = []
    for rk, q in enumerate(order, 1):
        cum |= {t for i in gs[q] for t in base(al[i])}; nal += len(gs[q]); curve.append((rk, nal / len(al), len(cum & allt) / len(allt)))
    cnt = collections.Counter(t for _, v in plan for t in v); sel = {'all alerts': range(len(al)), 'top 10 incidents': [i for q in order[:10] for i in gs[q]]}; o = {}
    for n, idx in sel.items():
        ft = {}
        for i in idx:
            for t in base(al[i]): ft[t] = min(ft.get(t, 9e18), al[i]['t'])
        pos = [(k, min(ft[t] for t in v if cnt[t] == 1 and t in ft)) for k, (st, v) in enumerate(plan) if any(cnt[t] == 1 and t in ft for t in v)]
        kt = kendalltau([x[0] for x in pos], [x[1] for x in pos]) if len(pos) > 2 else (np.nan, np.nan); o[n] = dict(alerts=len(list(idx)), technique_coverage=len(set(ft) & allt) / len(allt), steps_with_alert=sum(bool(v & set(ft)) for _, v in plan), ordered_steps=len(pos), kendall_tau=float(kt[0]), p=float(kt[1]))
    S[f'apt29_day{day}'] = dict(steps=len(plan), plan_techniques=len(allt), alerts_raw=len([r for r in R if r['name'] == f'apt29_day{day}'][0]['alerts']), alerts=len(al), incidents=len(gs), largest=sorted(map(len, gs), reverse=True)[:8], unmatched=sorted(allt - seen), **o); pd.DataFrame(curve, columns=['rank', 'alert_share', 'coverage']).to_csv(f'{out}/apt29_day{day}_curve.csv', index=False)
    pd.DataFrame([dict(rank=rk, score=s[q], alerts=len(gs[q]), hosts=' '.join(sorted({al[i]['host'] for i in gs[q]})), tactics=' '.join(sorted({x for i in gs[q] for x in al[i]['tactic']})), techniques=' '.join(sorted({t for i in gs[q] for t in base(al[i])})), rules=' | '.join(sorted({al[i]['title'] for i in gs[q]})[:6])) for rk, q in enumerate(order[:15], 1)]).to_csv(f'{out}/apt29_day{day}_incidents.csv', index=False)
S['lr_features'] = FE; json.dump(S, open(out + '/summary.json', 'w'), indent=1); print(json.dumps({k: v for k, v in S.items() if k != 'lr_coef'}, indent=1))
