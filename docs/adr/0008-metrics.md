# 8. Metrics that can be compared across schemes
**Decision.** The headline is the detection rate at 0.1% false positives, with ROC AUC and balanced macro-F1 beside it.
- *Oracle* sets the threshold on the test set's own benign flows. *Deployed* carries it over from validation data and
  also reports the false-positive rate that really results.
- **Ties.** Trees give many flows the same score. The alert rule flags a fixed share of tied flows, so the
  false-positive budget is spent exactly. Before this fix a tree with macro-F1 0.995 showed a detection rate of 0.
- **Balanced macro-F1.** Plain macro-F1 depends on the attack share, which ranges from under 0.1% to about 80% between
  test sets. We compute it as if both classes were equally common, and still store the plain value.
- Families with fewer than 20 test flows get no recall value.
- ± is the standard deviation over five seeds. It is not a confidence interval, because test sets overlap between seeds.
- Datasets are never pooled in a headline number.

**Sample caps.** Each fit uses about 50,000 training, 50,000 validation and 120,000 test flows. Families with up to
2,000 flows are kept whole.
