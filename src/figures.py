import os, json, numpy as np, pandas as pd, matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
plt.rcParams.update({'font.size': 8, 'axes.titlesize': 9, 'axes.labelsize': 9, 'xtick.labelsize': 7, 'ytick.labelsize': 7, 'legend.fontsize': 8, 'legend.frameon': False, 'axes.spines.top': False, 'axes.spines.right': False, 'axes.titlelocation': 'left', 'savefig.dpi': 400, 'savefig.bbox': 'tight'})
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'); BLUE, GREY, ORANGE, TEAL, LIGHT = '#1F4E9E', '#6B6B6B', '#C8641B', '#1B7F79', '#BDBDBD'
def check(fig, path, w=None): plt.close(fig)
def panel_letter(ax, s, dx=-.18, dy=1.02): ax.text(dx, dy, s, transform=ax.transAxes, fontweight='bold', fontsize=10)
def boxes(ax, B, A):
    """plain block diagram. B: name -> (x, y, w, h, text, colour); A: list of (from, to, label)"""
    from matplotlib.patches import FancyBboxPatch
    for n, (x, y, w, h, t, c) in B.items():
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle='round,pad=0,rounding_size=.08', fc=c + '18', ec=c, lw=1.1)); ax.text(x + w / 2, y + h / 2, t, ha='center', va='center', fontsize=7, linespacing=1.3)
    for p, q, (s, e) in A: ax.annotate('', xy=e, xytext=s, arrowprops=dict(arrowstyle='-|>', lw=1, color=GREY, shrinkA=1, shrinkB=1))
    ax.axis('off')

R = ROOT + '/results/'; O = ROOT + '/figures/'
fig, ax = plt.subplots(figsize=(7.2, 2.2)); ax.set_xlim(0, 10); ax.set_ylim(0, 2.6); T = [('Host telemetry\nSysmon, Security\nPowerShell', GREY), ('Sigma rules\n2,340 rules: level,\ntechnique', BLUE), ('Pairwise linker\nprobability of\nsame activity', BLUE), ('Incidents\nagglomeration with\nmean-link check', TEAL), ('Ranking\nadditive feature\ncontributions', ORANGE)]
boxes(ax, {i: (i * 2.06, .6, 1.72, 1.35, t, c) for i, (t, c) in enumerate(T)}, [(0, 0, ((i * 2.06 + 1.72, 1.27), ((i + 1) * 2.06, 1.27))) for i in range(4)]); fig.savefig(O + 'fig1_overview.png'); check(fig, O + 'fig1_overview.png')
M = {'Learned linker (proposed)': (BLUE, 'o', '-'), 'Additive graph (version 1)': (GREY, 'v', ':'), 'Host + time gap': (ORANGE, 's', '--'), 'Any shared process or logon': (TEAL, '^', '-.')}; A, B = pd.read_csv(R + 'cv_correlation.csv'), pd.read_csv(R + 'confirm_correlation.csv')
fig, ax = plt.subplots(1, 2, figsize=(7.2, 3.1), sharey=True, gridspec_kw=dict(wspace=.12)); W = sorted(A.window.unique())
for a, C, t, l in zip(ax, (A, B), ('Development recordings, cross-validated', 'Unseen collection, single run'), 'ab'):
    for k, (c, mk, ls) in M.items(): g = C[C.method == k].groupby('window').F1; a.errorbar([w / 60 for w in W], g.mean(), 1.96 * g.std() / 10, color=c, marker=mk, ls=ls, ms=4.5, lw=2 if 'prop' in k else 1.2, capsize=2, label=k)
    a.set_xscale('log'); a.set_xticks([2, 5, 15, 30, 60, 120], ['2', '5', '15', '30', '60', '120']); a.minorticks_off(); a.set_title(t); a.set_xlabel('Window holding 8 activities (min)'); a.set_ylim(.4, .95); panel_letter(a, l, dx=-.14 if l == 'a' else -.05)
ax[0].set_ylabel('Pairwise F1'); fig.legend(*ax[0].get_legend_handles_labels(), loc='lower center', ncol=2, bbox_to_anchor=(.5, -.17)); fig.savefig(O + 'fig2_correlation.png'); check(fig, O + 'fig2_correlation.png')
I = pd.read_csv(R + 'cv_explanations.csv').iloc[::-1]; L = dict(rule_rarity='Rarest rule in incident', mean_level='Mean rule severity', user_context='Share with named user', n_rules='Distinct rules', n_alerts='Alerts', powershell_share='PowerShell share', n_tactics='Distinct tactics', lineage_depth='Process lineage depth', duration_min='Duration', n_processes='Processes', n_images='Executables', n_techniques='Distinct techniques', max_level='Maximum severity', n_hosts='Hosts'); y = np.arange(len(I))
fig, ax = plt.subplots(1, 2, figsize=(7.2, 3.4), sharey=True, gridspec_kw=dict(wspace=.08)); ax[0].barh(y, I['shap'], xerr=I.shap_sd, color=BLUE, height=.62, error_kw=dict(lw=.8, ecolor=GREY)); ax[0].set_yticks(y, [L[f] for f in I.feature]); ax[0].set_xlabel('Mean |SHAP|, boosted trees (log-odds)'); ax[1].errorbar(I.coef, y, xerr=I.coef_sd, fmt='o', color=ORANGE, ms=4.5, lw=.9, ecolor=GREY); ax[1].axvline(0, color=GREY, lw=.8); ax[1].set_xlabel('Standardised logistic coefficient'); panel_letter(ax[0], 'a', dx=-.5); panel_letter(ax[1], 'b', dx=-.05); fig.savefig(O + 'fig3_explanations.png'); check(fig, O + 'fig3_explanations.png')
fig, ax = plt.subplots(figsize=(3.5, 2.6))
for d, c, mk in ((1, BLUE, 'o'), (2, ORANGE, 's')): q = pd.read_csv(f'{R}v2_apt29_day{d}_curve.csv'); ax.plot(np.r_[0, q['rank']], np.r_[0, q.coverage], color=c, marker=mk, ms=4, label=f'APT29 day {d}')
ax.set_xlabel('Incidents reviewed, in ranked order'); ax.set_ylabel('Plan techniques covered'); ax.set_ylim(0, 1); ax.legend(loc='upper left'); fig.savefig(O + 'fig4_apt29.png'); check(fig, O + 'fig4_apt29.png', 3.5)
# ---- mean F1 of the frozen methods on the four collections (the union rule on the first two from union_check.py, post hoc)
import json as _j, os as _o, matplotlib.pyplot as _p, pandas as _pd
_r = _o.path.join(_o.path.dirname(_o.path.abspath(__file__)), '..'); _L = lambda f: _j.load(open(_r + '/results/' + f)); _V, _K, _T, _U = _L('cv_summary.json')['mean'], _L('confirm_summary.json')['mean'], _L('confirm3_summary.json'), _L('confirm4_summary.json')
_C = _pd.read_csv(_r + '/results/union_check.csv').groupby(['collection', 'method']).F1.mean(); UN = 'Shared entity or host + time gap'
_p.rcParams.update({'font.size': 8, 'axes.labelsize': 8.5, 'xtick.labelsize': 7.5, 'ytick.labelsize': 8, 'axes.spines.top': False, 'axes.spines.right': False, 'savefig.dpi': 400, 'savefig.bbox': 'tight'}); _f, _a = _p.subplots(figsize=(6.4, 2.9))
_N = [('Any shared process or logon',) * 2, ('Host + time gap',) * 2, ('Additive graph (version 1)',) * 2, (None, UN), ('Learned linker (proposed)', 'Learned linker, version 2')]
_Q = [('Development', '#6B6B6B', 's'), ('Unseen 1', '#C8641B', '^'), ('Unseen 2', '#1F4E9E', 'o'), ('Unseen 3', '#2E7D4F', 'D')]
for _i, (_n, _m) in enumerate(_N):
    _x = ([_C['development (Security-Datasets)', UN], _C['first unseen (EVTX-ATTACK-SAMPLES)', UN]] if _n is None else [_V[_n]['F1'], _K[_n]['F1']]) + [_T['main']['mean'][_m]['F1'], _U['main']['mean'][_m]['F1']]
    _a.plot([min(_x), max(_x)], [_i, _i], color='#BBBBBB', lw=2, zorder=1)
    for _v, (_l, _c, _s) in zip(_x, _Q): _a.plot(_v, _i, _s, color=_c, ms=7, label=_l if _i == 0 else None, zorder=2)
_a.set_yticks(range(5), ['Shared process or logon', 'Host + time gap', 'Additive graph', 'Shared entity or host + time', 'Learned linker']); _a.set_ylim(-.5, 4.5); _a.set_xlim(.45, 1); _a.set_xlabel('Mean pairwise F1 over six window lengths'); _a.legend(frameon=False, ncol=4, loc='lower left', bbox_to_anchor=(-.05, 1)); _f.savefig(_r + '/figures/fig5_collections.png'); _p.close(_f)
