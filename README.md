# soc-path-correlator

Code and results for the manuscript *Explainable AI-Driven Security Event Correlation, Attack-Path Reconstruction and Incident Prioritisation for Intelligent SOC Operations* (not yet peer reviewed).

Runs Sigma rules over recorded Windows attacks, links alerts into incidents with a learned pairwise model, and ranks incidents with an explained model.

| Mean pairwise F1 | Development (cross-validated) | Unseen 1 | Unseen 2 | Unseen 3 (Splunk) |
|---|---|---|---|---|
| Learned linker | 0.766 | 0.844 | 0.913 | 0.642 |
| Additive graph (version 1) | 0.694 | 0.828 | 0.888 | 0.739 |
| Host + time gap | 0.655 | 0.741 | 0.829 | 0.689 |
| Any shared process or logon | 0.549 | 0.857 | 0.757 | 0.812 |
| Shared entity or host + time gap | 0.619* | 0.775* | 0.869 | 0.887 |

\* computed after the third test (`src/union_check.py`).

The linker was frozen before any unseen collection was read. It is best on short captures and worst on the third collection, whose activities last minutes to hours; no method is best everywhere, and the union rule has the best worst case. Leave one collection out (`src/loco.py`, recipe of version 3, nothing tuned on the held-out set): the retrained linker scores 0.629 / 0.879 / 0.930 / 0.713 on development / unseen 1 / unseen 2 / unseen 3, the union rule 0.618 / 0.795 / 0.881 / 0.885.

Duration-aware variants (`src/loco2.py`, same protocol): mean F1 over the four held-out collections 0.776 without timing features, 0.776 with gaps relative to the host alert rate, 0.813 for the linker joined with the shared-entity rule (union rule 0.795). Background alerts: the Sigma rules raise no alert on the NextronSystems evtx-baseline Windows 10 goodware logs (`src/extract_benign.py`).

Incident ranking: a learned ranking failed on unseen 2; the sum of severities, fixed in advance (`results/rank4_frozen.json`), raised average precision from 0.56 to 0.67 on unseen 3. Hashes taken before the third run: `results/v4_frozen_before_splunk.sha256`.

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
PYTHONHASHSEED=0 PYTHONPATH=. python report_v2.py ../data
# third collection: Splunk attack_data commit 5950536c63, selection in results (see extract_splunk.py)
PYTHONHASHSEED=0 PYTHONPATH=. python extract_splunk.py ../data ../results/alerts_splunk.pkl
PYTHONHASHSEED=0 PYTHONPATH=. python rank4.py develop && PYTHONHASHSEED=0 PYTHONPATH=. python confirm4.py && PYTHONHASHSEED=0 PYTHONPATH=. python rank4.py confirm
PYTHONHASHSEED=0 PYTHONPATH=. python union_check.py && PYTHONHASHSEED=0 PYTHONPATH=. python loco.py && cd ..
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
