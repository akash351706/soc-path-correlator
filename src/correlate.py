"""Entity-graph alert correlation with rarity weighting, plus simple baselines."""
import numpy as np, collections, math, datetime as dt
from scipy.sparse import coo_matrix
from scipy.sparse.csgraph import connected_components
SYSLOG = {'0x3e7', '0x3e4', '0x3e5', '0x0', None, ''}
def ts(s):
    s = str(s).replace('Z', '').replace('T', ' ')
    for f in ('%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S'):
        try: return dt.datetime.strptime(s[:26], f).timestamp()
        except ValueError: pass
    return float('nan')
def prepare(rec, depth=3, window=60):
    """de-duplicate (rule, process, host) within a minute and attach entities"""
    P = rec['proc']; seen, out = {}, []
    logon_ip = collections.defaultdict(set)
    for t, h, lid, user, ip, ty in rec['logon']:
        if ip and ip not in ('-', '::1', '127.0.0.1') and lid not in SYSLOG: logon_ip[h, lid].add(ip.replace('::ffff:', ''))
    cnt = collections.Counter((h, (sip or '').replace('::ffff:', '')) for _, h, _, sip, *_ in rec['net'] if sip and ':' not in sip.replace('::ffff:', '') and not sip.startswith('127.')); hostip = {}
    for (h, i), _ in sorted(cnt.items(), key=lambda x: (-x[1], x[0])): hostip.setdefault(h, i)  # most frequent IPv4 source address
    for a in sorted(rec['alerts'], key=lambda a: str(a['ts'])):
        t = ts(a['ts'])
        if t != t: continue
        k = (a['rule'], a['guid'] or a['image'], a['host'])
        if k in seen and t - seen[k] < window: continue
        seen[k] = t; e = []; g = a['guid']; d = 0
        if g: e.append(('p', g, 1.0))
        x = g
        while x in P and d < depth: x = P[x][0]; d += 1; e.append(('p', x, .6 ** d)) if x else None
        if a['tguid']: e.append(('p', a['tguid'], .5))
        if a['logon'] not in SYSLOG:
            e.append(('l', a['host'] + a['logon'], .8))
            for ip in sorted(logon_ip.get((a['host'], a['logon']), ())): e.append(('src', ip, .5))
        u = a['user'].split('\\')[-1].lower()
        if u and u not in ('system', 'local service', 'network service', '-') and not u.endswith('$'): e.append(('u', u, .3))
        if a['target']: e.append(('f', a['target'].lower()[-120:], .5))
        if a['dst']: e.append(('dst', a['dst'], .3))
        if hostip.get(a['host']): e.append(('src', hostip[a['host']], .1))
        out.append(dict(a, t=t, ent=e, depth=d))
    return out
def _comp(n, i, j): return connected_components(coo_matrix((np.ones(len(i)), (i, j)), shape=(n, n)), directed=False)[1]
def host_time(A, gap=900):
    last, i, j = {}, [], []
    for k in sorted(range(len(A)), key=lambda k: A[k]['t']):
        h = A[k]['host']
        if h in last and A[k]['t'] - A[last[h]]['t'] <= gap: i.append(last[h]); j.append(k)
        last[h] = k
    return _comp(len(A), i, j)
def same_rule(A, gap=900):
    last, i, j = {}, [], []
    for k in sorted(range(len(A)), key=lambda k: A[k]['t']):
        for q in A[k]['tactic'] or ['none']:
            h = (A[k]['host'], q)
            if h in last and A[k]['t'] - A[last[h]]['t'] <= gap: i.append(last[h]); j.append(k)
            last[h] = k
    return _comp(len(A), i, j)
def entity_any(A, kinds=('p', 'l')):
    last, i, j = {}, [], []
    for k, a in enumerate(A):
        for ty, v, w in a['ent']:
            if ty in kinds:
                if (ty, v) in last: i.append(last[ty, v]); j.append(k)
                last[ty, v] = k
    return _comp(len(A), i, j)
def weighted(A, theta=.35, tau=1800, rarity=True, kinds=None, span=40, wh=0., tau_h=120):
    """edge weight = sum over shared entities of relation strength x rarity x exp(-dt/tau), plus a host-adjacency term.
    rarity(e) = log(1+N/n_e)/log(1+N): an entity touched by most alerts (a long-lived service host) carries little evidence.
    host term: wh x exp(-dt/tau_h) / c, where c is the number of distinct process trees alerting on that host between the
    two alerts and tau_h either side: adjacency in time is strong evidence on a quiet host and weak evidence on a busy one"""
    n = len(A); idx = collections.defaultdict(list)
    for k, a in enumerate(A):
        best = {}
        for ty, v, w in a['ent']:
            if kinds is None or ty in kinds: best[ty, v] = max(best.get((ty, v), 0), w)
        for e, w in best.items(): idx[e].append((a['t'], k, w))
    W = collections.defaultdict(float); Nl = math.log(1 + n)
    for e, L in idx.items():
        if len(L) < 2: continue
        L.sort(); r = math.log(1 + n / len(L)) / Nl if rarity else 1.0
        for x in range(len(L)):
            for y in range(x + 1, min(x + 1 + span, len(L))):
                d = L[y][0] - L[x][0]
                if d > 4 * tau: break
                i, j = sorted((L[x][1], L[y][1])); W[i, j] += min(L[x][2], L[y][2]) * r * math.exp(-d / tau)
    if wh:
        tree = entity_any(A, ('p',)); H = collections.defaultdict(list)
        for k, a in enumerate(A): H[a['host']].append((a['t'], k))
        for L in H.values():
            L.sort(); T = np.array([x[0] for x in L])
            for x in range(len(L) - 1):
                d = L[x + 1][0] - L[x][0]
                if d > 4 * tau_h: continue
                lo, hi = np.searchsorted(T, [L[x][0] - tau_h, L[x + 1][0] + tau_h]); c = len({tree[L[q][1]] for q in range(lo, hi)}) if rarity else 1
                i, j = sorted((L[x][1], L[x + 1][1])); W[i, j] += wh * math.exp(-d / tau_h) / max(1, c - 1)
    E = [k for k, w in W.items() if w >= theta - 1e-9]
    return _comp(n, [k[0] for k in E], [k[1] for k in E]) if E else np.arange(n)
def pairs(y, c):
    """pairwise precision / recall / F1 and adjusted Rand index"""
    from sklearn.metrics import adjusted_rand_score
    from sklearn.metrics.cluster import contingency_matrix
    M = contingency_matrix(y, c).astype(float); t = (M ** 2).sum() - M.sum(); p = (M.sum(0) ** 2).sum() - M.sum(); r = (M.sum(1) ** 2).sum() - M.sum()
    P, R = t / p if p else 1., t / r if r else 1.
    return dict(precision=P, recall=R, F1=2 * P * R / (P + R) if P + R else 0., ARI=adjusted_rand_score(y, c), incidents=len(set(c)))
