# 5. NFStream 6.6.0, 60 s idle timeout, payload accounting, corrected labels
**Decision.** Idle timeout 60 s, active timeout 1800 s, payload-only byte counts, no payload inspection.
Labels follow the corrected logic of Liu, Engelen et al. (CNS 2022), rewritten as YAML rules.
Attack flows that carried no malicious payload ("attempted") count as benign. The authors advise this when in doubt and leave the choice to the researcher.
Rules match a flow in both directions, because NFStream sometimes takes the server as the source.

**Why 60 s and not the default 120 s.** NFStream does not end a flow at TCP FIN. DoS Hulk reuses source ports,
so at 120 s about 12 connections were glued into each flow. CIC-IDS2017 DoS Hulk flows (authors: 158,468):

| idle timeout | Hulk flows | median SYNs per flow |
|---|---|---|
| 120 s | 14,071 | 12 |
| 60 s | 155,997 | 1 |
| 30 s | 156,512 | 1 |

The choice was made from these counts, before any model was trained on re-extracted flows.

**What remains.** On 16-02-2018 the tool reuses ports within seconds: 1.88 million SYNs still end up in 60,893 flows.
The authors' thresholds were tuned on a fixed CICFlowMeter; `results/label_check.md` compares both tools.
