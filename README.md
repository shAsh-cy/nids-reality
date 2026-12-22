# NIDS Reality Check

**Do flow-based machine-learning intrusion detectors still work once labels and flow construction are fixed, and the test uses attacks or networks they have never seen?**

**Not reliably.** XGBoost trained on CIC-IDS2017 finds 99.9% of attacks at 0.1% false positives on a random split. That falls to 29.9% on average when one attack family is hidden from training, 3.4% on the other public dataset and 0.4% on our own lab traffic. It stays at 94.4% on later days of the same dataset, whose new attacks are mostly DDoS. The same test on CSE-CIC-IDS2018, where the later attacks are also mostly DDoS, gives only 2.6%. Correcting the data did not lower the random-split score (99.4% with the published files, 99.9% after correction). At a budget of 0.1% false positives, these detectors miss most attacks from unseen families and other networks, with exceptions such as DDoS when only that family was hidden. With more false alarms, some attack types do transfer.

![Detection rate at 0.1% false positives, trained on CIC-IDS2017](results/figures/tpr_oracle_cicids2017.png)

Open `results/dashboard.html` in a browser for the interactive version.

## Results

Share of attacks found at 0.1% false positives (mean ± standard deviation over five seeds):

<!-- table:headline -->
| trained on | scheme | decision_tree | isolation_forest | mlp | random_forest | xgboost |
| --- | --- | --- | --- | --- | --- | --- |
| cicids2017 | original_random | 0.510 ± 0.066 | 0.023 ± 0.015 | 0.870 ± 0.069 | 0.989 ± 0.004 | 0.994 ± 0.003 |
| cicids2017 | corrected_random | 0.814 ± 0.172 | 0.000 ± 0.000 | 0.990 ± 0.001 | 0.999 ± 0.000 | 0.999 ± 0.000 |
| cicids2017 | temporal | 0.014 ± 0.005 | 0.000 ± 0.000 | 0.934 ± 0.002 | 0.941 ± 0.001 | 0.944 ± 0.001 |
| cicids2017 | leave_one_family_out | 0.182 ± 0.038 | 0.000 ± 0.000 | 0.174 ± 0.002 | 0.315 ± 0.074 | 0.299 ± 0.049 |
| cicids2017 | cross_dataset | 0.008 ± 0.010 | 0.002 ± 0.001 | 0.005 ± 0.004 | 0.021 ± 0.005 | 0.034 ± 0.034 |
| cicids2017 | lab | 0.007 ± 0.010 | 0.000 ± 0.000 | 0.003 ± 0.000 | 0.019 ± 0.007 | 0.004 ± 0.000 |
| cicids2017+csecicids2018 | lab | 0.015 ± 0.006 | 0.000 ± 0.000 | 0.014 ± 0.008 | 0.027 ± 0.005 | 0.007 ± 0.003 |
| csecicids2018 | corrected_random | 0.465 ± 0.075 | 0.018 ± 0.004 | 0.931 ± 0.024 | 0.999 ± 0.000 | 0.999 ± 0.000 |
| csecicids2018 | temporal | 0.001 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.551 ± 0.370 | 0.026 ± 0.057 |
| csecicids2018 | leave_one_family_out | 0.084 ± 0.018 | 0.018 ± 0.011 | 0.011 ± 0.021 | 0.134 ± 0.042 | 0.159 ± 0.005 |
| csecicids2018 | cross_dataset | 0.005 ± 0.001 | 0.000 ± 0.000 | 0.002 ± 0.001 | 0.022 ± 0.001 | 0.031 ± 0.013 |
| csecicids2018 | lab | 0.004 ± 0.007 | 0.000 ± 0.000 | 0.010 ± 0.001 | 0.004 ± 0.003 | 0.002 ± 0.001 |
<!-- /table -->

What the schemes mean:

| Scheme | Test |
|---|---|
| `original_random` | Published 2017 CSV files, random split, every feature, duplicates kept: the flattering setup |
| `corrected_random` | Flows rebuilt from the PCAPs, corrected labels, duplicates removed, random split |
| `temporal` | Train on early days, test on later days, which contain only new attack families |
| `leave_one_family_out` | One attack family is hidden from training, then tested; averaged over families |
| `cross_dataset` | Train on one public dataset, test on the other |
| `lab` | Train on public data, test on our own captures |

**Language model pilot** (`qwen2.5:7b-instruct`, a few examples in the prompt). With examples from CIC-IDS2017 and tests on CSE-CIC-IDS2018, its ROC AUC was 0.65, against 0.846 for XGBoost on the same 14 values. With examples from CSE-CIC-IDS2018 and tests on CIC-IDS2017, its ROC AUC was 0.71, against 0.995 for XGBoost on the same 14 values. The language model ranked flows better in 1 of 8 comparisons with trees (decision_tree (all features)). It needed about 5 seconds and 878 tokens per flow on a laptop CPU that was also doing other work. XGBoost was roughly 20,000 times faster. This is one model, one prompt, one seed and 58 test flows per split, half of them attacks, so it is an indication and not comparable with the main tables.

## What went wrong on the way

These faults would have changed the results without raising an error. The last three have a regression test. The first is a setting in `configs/study.yaml`, and it remains in part of the 2018 DoS Hulk traffic.

- **Merged connections.** At NFStream's default timeout, about 12 DoS Hulk connections became one flow ([ADR 5](docs/adr/0005-exporter-and-labels.md)).
- **Vanishing packets.** NFStream silently drops packets with an IPv4 length of zero, which hosts with segmentation offload can record: 920 of 451,900 packets in one capture ([ADR 7](docs/adr/0007-capture-repair.md)).
- **Attacks labelled benign.** Rules matched only client-to-server flows, but NFStream sometimes saw the server first.
- **Tied scores.** A tree with a macro-F1 of 0.995 showed a detection rate of 0 at a strict threshold ([ADR 8](docs/adr/0008-metrics.md)).

Our 2017 labels against the counts of the authors who corrected the dataset:

<!-- table:label_check -->
| attack | authors (fixed CICFlowMeter) | ours (NFStream) |
| --- | --- | --- |
| botnet | 736 | 736 |
| ddos | 95,144 | 93,178 |
| dos goldeneye | 7,567 | 7,916 |
| dos hulk | 158,468 | 158,026 |
| dos slowhttptest | 1,740 | 2,670 |
| dos slowloris | 3,859 | 5,052 |
| ftp-patator | 3,972 | 3,991 |
| heartbleed | 11 | 1 |
| infiltration | 36 | 16 |
| infiltration - portscan | 71,767 | 66,528 |
| portscan | 159,066 | 160,196 |
| ssh-patator | 2,961 | 2,961 |
| web attack - brute force | 73 | 73 |
| web attack - sql injection | 13 | 13 |
| web attack - xss | 18 | 18 |
<!-- /table -->

## Run it

You need Linux or WSL 2, [uv](https://docs.astral.sh/uv/), `editcap` and `reordercap` (`sudo apt install wireshark-common`), and about 25 GB of disk.

```bash
uv sync --all-groups
uv run nids extract cicids2017 csecicids2018   # downloads about 60 GB, keeps packet headers only
sudo lab/run_lab.sh 8                          # isolated lab; also needs nmap, hydra, tcpdump and ethtool
uv run nids extract lab
uv run nids label cicids2017 csecicids2018 lab
mv results/runs.jsonl results/runs.published.jsonl   # stored runs are skipped, so set ours aside
uv run nids run                                # all schemes, models and seeds; safe to interrupt
uv run nids compare-llm cross_dataset          # needs Ollama running and: ollama pull qwen2.5:7b-instruct
uv run nids report && uv run python scripts/fill_tables.py
```

Before `nids run`, put the published CSV files as Parquet in `data/published/` (source: `bvsam/cic-ids-2017`, folder `machine_learning`, on Hugging Face). Without them the run stops at `original_random`; to leave that scheme out, use `uv run nids run corrected_random temporal leave_one_family_out cross_dataset lab`.

## Design

Hexagonal architecture: `domain → ports → application → adapters → bootstrap → interfaces`, enforced by import-linter. A new dataset, exporter, model or test scheme is a new class registered in `bootstrap/container.py`. Decisions are recorded in [docs/adr](docs/adr).

Checks: `ruff`, `mypy --strict`, `import-linter`, and `pytest` with at least 85% coverage of domain and application code.

## Limits

- UNSW-NB15 is not included. Its website is offline until 4 January 2027 and we found no mirror of the raw captures.
- For 2018 we use the attacked hosts and four or five workstations per day. All attacks come from the attacked hosts, so host type and label are partly confounded.
- Packet sizes depend on where traffic was recorded, which limits every comparison between datasets.
- The lab is one scripted recording between Linux network namespaces, not virtual machines.
- Near-duplicate flows remain after exact deduplication, so random splits are still flattering.

## Data and ethics

Only public captures and our own isolated lab traffic. We share scripts, not captures. Please cite the dataset authors; references are in [the paper draft](docs/paper/paper.md).

## Licence

Code: [MIT](LICENSE). The datasets keep their own terms.
