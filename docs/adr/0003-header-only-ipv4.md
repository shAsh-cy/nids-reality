# 3. Keep 128 bytes per packet, IPv4 only
**Decision.** Captures are truncated to 128 bytes per packet while they download, then time-ordered.
**Evidence.** On the first 250 MB of Tuesday 2017, NFStream gave the same number of IPv4 flows per protocol
from full and truncated packets. Every mismatch we inspected was IPv6 link-local UDP, which NFStream drops when truncated.
All labelled attacks use IPv4, so the exporter filters on `ip`. A test guards the equivalence.
**Note.** `tcpdump -s` does not truncate when it reads from a file; `editcap -s` does.
