# Project 04 — Network Traffic Analysis and Intrusion Detection

**Objective:** identify a port-scan-like pattern and a repeated DNS-query pattern from flow metadata, then state what the evidence can and cannot prove.

## Run the offline exercise

```bash
python 04-Network-Traffic-Analysis/scripts/analyze_flows.py \
  --input 04-Network-Traffic-Analysis/data/network_flows.csv \
  --output 04-Network-Traffic-Analysis/output
```

The dataset is synthetic flow metadata, not a PCAP. Addresses are documentation-only. The program reads a local CSV and does not send or capture network traffic.

## What the detector looks for

- A source sending traffic to the same destination across at least 10 distinct destination ports within a 60-second bucket.
- Repeated DNS queries for the same source/domain at regular intervals. The sample's exact pattern is intentionally easy to spot; a true beaconing assessment needs richer context and longer observation windows.

## Hands-on extension

1. Capture benign traffic from your own host-only VM network using Wireshark.
2. Filter for DNS, TCP SYNs and connection attempts.
3. Export a small, sanitised flow table or create a synthetic CSV from observations.
4. Compare what packet capture reveals with what a simple flow summary misses.
5. If you add Suricata or Zeek, document the sensor interface, rules/policies, event fields and limitations.

## Deliverables

- `output/analysis.json` — detector results.
- `reports/network-investigation.md` — sample analyst report.

## Limitations

Flow metadata does not contain full packet payloads, TLS content or definitive application intent. The simple detector is vulnerable to benign administrative activity, monitoring tools, proxies and sparse scans. A repeated DNS name alone does not prove command-and-control or malware.

## Evidence checklist

- [ ] Show your own Wireshark capture from a private lab.
- [ ] Explain packet filters used and why.
- [ ] Identify source, destination, ports, protocol and timestamps.
- [ ] Document at least one benign explanation for each alert.
- [ ] Explain the difference between packet, flow and IDS alert evidence.
