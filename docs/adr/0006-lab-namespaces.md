# 6. The lab uses network namespaces instead of virtual machines
**Decision.** Four Linux network namespaces share one bridge that has no uplink and no default route.
**Why.** The machine has no hypervisor guests and little free disk. Namespaces give the same isolation on the wire.
**Limits.**
- Every host has the same Linux TCP stack, users are scripted, and there is one recording of about eight minutes.
- Attack and benign scripts differ in headers and fixed payload sizes. On the first recording a depth-2 tree
  trained inside the lab reached 0.98 macro-F1, so a model trained on lab data would prove nothing.
- Read the lab as a smoke test on fresh traffic for models trained elsewhere, not as field data.

**Correction.** The first recording drew an independent delay per packet, which put 45% of TCP data segments out of
order. It was discarded. The delay queue now has a rate, which keeps packets in order.
