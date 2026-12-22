# 5. NFStream 6.6.0, payload accounting, corrected labels
**Decision.** Idle timeout 120 s, active timeout 1800 s, payload-only byte counts, no payload inspection.
Labels follow the corrected logic of Liu, Engelen et al. (CNS 2022), rewritten as YAML rules.
Attack flows that carried no malicious payload ("attempted") count as benign, as those authors recommend.
**Caveat.** Their thresholds were tuned on a fixed CICFlowMeter. NFStream does not end a flow at TCP FIN,
so counts differ; `results/label_check.md` compares both.
