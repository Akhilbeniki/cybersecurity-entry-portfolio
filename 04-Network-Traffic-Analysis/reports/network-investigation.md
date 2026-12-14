# Network Investigation — Synthetic Flow Dataset

**Evidence status:** illustrative analysis of generated flow records, not a live capture.

## Findings

1. Source `192.0.2.10` contacted destination `192.0.2.20` on 12 distinct TCP destination ports in one 60-second bucket. This is scan-like fan-out.
2. Source `192.0.2.30` issued five DNS queries for `api-check.example` at approximately 60-second intervals. This is a repeated-query pattern.

## Assessment

The first pattern is consistent with port discovery, but an approved inventory scanner or monitoring tool could explain it. The DNS pattern is periodic, but a legitimate health check or telemetry agent could produce the same appearance. Neither pattern proves malicious activity.

## Follow-up evidence required

- TCP flags and connection outcomes (SYN/SYN-ACK/RST), if available.
- Asset ownership and authorised scanner inventory.
- DNS resolver logs, query response codes, TTLs and endpoint process context.
- Endpoint process/network telemetry and destination reputation checked through approved tooling.
- A longer observation window to assess periodicity and baseline behaviour.

## Recommended analyst disposition

Classify as two leads requiring validation. Do not block an address or isolate an endpoint solely from this synthetic metadata exercise.
