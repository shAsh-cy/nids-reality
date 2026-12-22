# 2. Where each dataset comes from (verified 2026-12-22)
| Dataset | Official route | What we use |
|---|---|---|
| CIC-IDS2017 | UNB form asks for personal details; its server was also down for maintenance | Hugging Face mirror `bencorn/CICIDS2017`. All five SHA-256 digests equal those of a second mirror, `bvsam/cic-ids-2017`. No official digest was available to compare with. |
| CSE-CIC-IDS2018 | AWS open data, no account | HTTP range requests pull 59 single-host PCAPs out of nine 38-59 GB archives, CRC-32 checked (64 selected, 5 skipped, see `configs/datasets/csecicids2018.yaml`) |
| UNSW-NB15 | UNSW site offline 18 Dec 2026 - 4 Jan 2027; no raw-PCAP mirror found | **Not included.** Published CSVs would break the one-exporter rule |

**Consequences.** 2018 contains the attacked hosts plus four or five workstations per day, not the whole network.
All attacks come from the attacked hosts, while most benign flows come from the workstations, so host type and label are partly confounded.
Tuesday 20-02-2018 (LOIC-HTTP) is a RAR archive, which cannot be read member by member, so it is left out.
