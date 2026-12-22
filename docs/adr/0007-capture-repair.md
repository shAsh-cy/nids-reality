# 7. Repair captures before exporting flows
**Problem 1.** The 2018 captures were recorded on the hosts. With segmentation offload, large outgoing packets carry an
IPv4 total length of zero. NFStream drops them without a warning. In one capture tcpdump counted 451,900 IPv4 packets,
920 of them with length zero, and the exported flows added up to 450,980.
**Problem 2.** The 2017 capture point recorded some packets twice within microseconds (4.7% of the Friday capture).

**Decision.** `RepairingExporter` wraps the real exporter. It restores a zero IPv4 length from the recorded frame length,
and drops a byte-identical packet seen again within 100 microseconds if it carries a non-zero IP identifier.
**What remains.** Offload also merges real packets into larger ones at some capture points. Packet sizes and counts
therefore depend on where traffic was recorded, which limits every comparison between datasets.
