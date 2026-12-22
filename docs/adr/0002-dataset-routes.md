# 2. Where each dataset comes from (verified 2026-12-22)
| Dataset | Official route | What we use |
|---|---|---|
| CIC-IDS2017 | UNB form asks for personal details; its server was also down for maintenance | Hugging Face mirror `bencorn/CICIDS2017`. All five SHA-256 digests equal those of a second mirror, `bvsam/cic-ids-2017`. No official digest was available to compare with. |
| CSE-CIC-IDS2018 | AWS open data, no account | HTTP range requests pull 64 single-host PCAPs (8.5 GB) out of nine 38-59 GB archives, CRC-32 checked |
| UNSW-NB15 | UNSW site offline 18 Dec 2026 - 4 Jan 2027; no raw-PCAP mirror found | **Not included.** Published CSVs would break the one-exporter rule |

**Consequences.** 2018 contains the attacked host plus five workstations per day, not the whole network.
Tuesday 20-02-2018 (LOIC-HTTP) is a RAR archive, which cannot be read member by member, so it is left out.
