# 6. The lab uses network namespaces instead of virtual machines
**Decision.** Four Linux network namespaces share one bridge that has no uplink and no default route.
**Why.** The machine has no hypervisor guests and little free disk. Namespaces give the same isolation on the wire.
**Limits.** Every host has the same Linux TCP stack, delay is simulated (4 ± 2 ms), users are scripted,
and it is one 14-minute recording. Read the lab results as a smoke test on fresh traffic, not as field data.
