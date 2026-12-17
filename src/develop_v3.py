"""Version 3 of the linker. Two collections are now development data (Security-Datasets, EVTX-ATTACK-SAMPLES). Design choices are made by transfer between
collections: train on one, test on the other, both ways. The third collection (EVTX-to-MITRE-Attack) is not read here."""
import pickle, json, itertools, collections, numpy as np, pandas as pd, lightgbm as lgb
import correlate as co, linker as lk
rd = lambda f: {r['name']: co.prepare(r) for r in pickle.load(open('../results/' + f, 'rb'))}
O, E = rd('alerts.pkl'), rd('alerts_evtx.pkl'); O = {k: v for k, v in O.items() if not k.startswith('apt29') and len(v) >= 3}; E = {k: v for k, v in E.items() if len(v) >= 3}; WIN = (120, 300, 900, 1800, 3600, 7200)
def mix(D, names, K, r, win):
    o = []
    for i, n in enumerate(r.choice(names, K, replace=False)): al = D[n]; sh = r.uniform(0, win) - al[0]['t']; o += [dict(a, t=a['t'] + sh, y=i) for a in al]
    return sorted(o, key=lambda a: a['t'])
SETS = {'all': list(range(16)), 'portable': [k for k, f in enumerate(lk.F) if f not in ('host_rate', 'trees_between', 'host_order')], 'relations': [0, 1, 2, 3, 4, 5, 6, 7, 10]}
def train(streams, cols, leaves=15, n=200):
    X, y, w = [], [], []
    for m in streams: P = lk.candidates(m); X.append(lk.pair_features(m, P)[:, cols]); q = np.array([m[i]['y'] == m[j]['y'] for i, j in P], int); y.append(q); w.append(np.full(len(q), 1 / max(len(q), 1)))
    return lgb.LGBMClassifier(n_estimators=n, learning_rate=.05, num_leaves=leaves, min_child_samples=100, subsample=.8, subsample_freq=1, colsample_bytree=.8, reg_lambda=5, random_state=7, n_jobs=1, verbose=-1).fit(np.vstack(X), np.concatenate(y), sample_weight=np.concatenate(w) * 1e3)
def score(m, cols, q): P = lk.candidates(q); return (list(P), m.predict_proba(lk.pair_features(q, P)[:, cols])[:, 1]) if P else ([], np.zeros(0))
GRID = list(itertools.product((.2, .3, .4, .5, .6, .7), (0, .2, .3, .4, .5)))
if __name__ == '__main__':
    r = np.random.default_rng(3); on, en = sorted(O), sorted(E); half = lambda L, r: np.array_split(r.permutation(L), 3); of, ef = half(on, r), half(en, r); rows = []
    S = lambda D, L, seed, reps: [mix(D, L, 8, np.random.default_rng(seed + 97 * w + s), w) for w in WIN for s in range(reps)]
    TE = {('O', k): S(O, of[k], 10 ** 6 + k, 4) for k in range(3)} | {('E', k): S(E, ef[k], 2 * 10 ** 6 + k, 4) for k in range(3)}
    def ev(tag, f, D, k, setting=()):
        for q in TE[D, k]: rows.append((tag, *setting, D, k, co.pairs([a['y'] for a in q], f(q))['F1']))
    for k in range(3):
        rest = lambda fs: [x for j in range(3) if j != k for x in fs[j]]; SO, SE = S(O, rest(of), 3 * 10 ** 6 + k, 8), S(E, rest(ef), 4 * 10 ** 6 + k, 8)
        for cs, cols in SETS.items():
            for src, tr in (('train O', SO), ('train E', SE), ('train both', SO + SE)):
                m = train(tr, cols)
                for D in 'OE':
                    for q in TE[D, k]:
                        pa, p = score(m, cols, q); y = [a['y'] for a in q]
                        for th, v in GRID: rows.append((f'{cs}|{src}', th, v, D, k, co.pairs(y, lk.cluster(len(q), pa, p, th, v))['F1']))
        for D in 'OE': ev('entity', co.entity_any, D, k, (0, 0)); [ev('host_time', lambda q, g=g: co.host_time(q, g), D, k, (g, 0)) for g in (30, 60, 300)]
        print(k, flush=True)
    R = pd.DataFrame(rows, columns='method a b test fold F1'.split()); T = R.groupby(['method', 'a', 'b', 'test']).F1.mean().unstack('test'); T['mean'] = T.mean(axis=1); R.groupby(['method', 'a', 'b', 'test']).F1.mean().to_csv('../results/v3_development.csv'); pd.set_option('display.width', 200)
    print(T.loc[T.groupby('method')['mean'].idxmax()].round(3))
    for cs in SETS:  # transfer score: O->E and E->O at the same settings
        a = T.loc[f'{cs}|train O']['E']; b = T.loc[f'{cs}|train E']['O']; t = (a + b) / 2; print(cs, 'transfer', round(t.max(), 3), t.idxmax(), 'O>E', round(a[t.idxmax()], 3), 'E>O', round(b[t.idxmax()], 3))
