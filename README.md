# soc-path-correlator

Code and results for the manuscript *Explainable AI-Driven Security Event Correlation, Attack-Path Reconstruction and Incident Prioritisation for Intelligent SOC Operations* (not yet peer reviewed).

Runs Sigma rules over recorded Windows attacks, links alerts into incidents with a learned pairwise model, and ranks incidents with an explained model.

| Mean pairwise F1 | Development (cross-validated) | Unseen collection 1 | Unseen collection 2 |
|---|---|---|---|
| Learned linker | 0.766 | 0.844 | 0.913 |
| Additive graph (version 1) | 0.694 | 0.828 | 0.888 |
| Host + time gap | 0.655 | 0.741 | 0.829 |
| Any shared process or logon | 0.549 | 0.857 | 0.757 |

The linker was frozen before either unseen collection was read. Its lead over version 1 is not significant on unseen data. Retraining on two collections (version 3) gave no clear gain and was worse when many activities are single alerts. The incident ranking model is no better than random order on unseen collection 2.

## Reproduce

```bash
pip install -r requirements.txt
bash scripts/fetch_data.sh data
cd src && PYTHONPATH=. python test_engine.py
PYTHONPATH=. python extract_alerts.py ../data ../results      # about 8 minutes on 2 cores; alerts.pkl is included
PYTHONHASHSEED=0 PYTHONPATH=. python extract_evtx.py ../data ../results/alerts_evtx.pkl
PYTHONHASHSEED=0 PYTHONPATH=. python develop_v2.py      # development only: writes the model and settings
PYTHONHASHSEED=0 PYTHONPATH=. python confirm_v2.py      # the single confirmation run
PYTHONHASHSEED=0 PYTHONPATH=. python extract_mitre.py ../data ../results/alerts_mitre.pkl
PYTHONHASHSEED=0 PYTHONPATH=. python develop_v3.py      # retraining study
PYTHONHASHSEED=0 PYTHONPATH=. python confirm_v3.py freeze && PYTHONHASHSEED=0 PYTHONPATH=. python confirm_v3.py run && PYTHONHASHSEED=0 PYTHONPATH=. python confirm_v3_extra.py
PYTHONHASHSEED=0 PYTHONPATH=. python report_v2.py ../data && cd ..
python src/figures.py
```

The figures can be redrawn from the included result files without the data.

## Files

- `src/sigma_engine.py` rule evaluator; `src/extract_alerts.py` events to alerts; `src/linker.py` learned linker; `src/correlate.py` version 1 and baselines; `src/develop_v2.py`, `src/confirm_v2.py`, `src/report_v2.py` experiments; `src/experiment.py` the earlier version 1 study, kept for the record
- `results/v2_frozen_before_evtx.sha256`, `results/v3_frozen_before_mitre.sha256`: hashes recorded before the two confirmation runs
- `results/` every number in the paper; `figures/` the paper figures; `scripts/fetch_data.sh` public data at fixed commits

## Limits

Version 1 was not blind to its test recordings, so all Security-Datasets recordings are treated as development data and the linker was confirmed on a separate collection.

The relevance label is a proxy built from technique tags. No analyst took part.

## Data and licence

The data belong to their original projects and are not redistributed here. The code is under the MIT licence. Generative AI (Claude, Anthropic) was used to write the code.
