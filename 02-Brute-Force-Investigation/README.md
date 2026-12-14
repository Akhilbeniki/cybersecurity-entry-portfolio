# Project 02 — Brute-Force Detection and Incident Investigation

**Objective:** identify a cluster of failed logons, correlate the evidence, assess whether a later successful logon changes severity, and write an analyst-quality incident record.

## Run the offline exercise

From the repository root:

```bash
python 02-Brute-Force-Investigation/scripts/detect_bruteforce.py \
  --input 02-Brute-Force-Investigation/data/auth_events.jsonl \
  --output 02-Brute-Force-Investigation/output
```

The sample is fully synthetic. It uses documentation-only IP addresses and fictional accounts/hosts. The detector groups failures by source IP and account over a rolling time window. A correlated success is flagged as additional context, not as proof that an account was compromised.

## Analyst workflow

1. Validate the data source, time zone, event IDs and field meanings.
2. Determine the time window and count failures by source, account and host.
3. Check for a successful logon after the failure burst.
4. Inspect logon type, account privilege, host role, source ownership and expected administrative activity.
5. Assess severity based on impact and confidence, not event count alone.
6. Preserve evidence and escalate according to the organisation's incident process.
7. Recommend authorised containment, credential hygiene and monitoring actions.

## Deliverables

- `output/detections.csv` — generated detection summary.
- `output/events_enriched.csv` — event-level normalised data.
- `reports/incident-report.md` — example report, labelled synthetic.

## Limitations to discuss

This small script is a teaching detector, not a replacement for SIEM correlation. It does not understand domain trust, NAT attribution, VPN identity, service-account baselines, password spraying across many accounts or distributed brute-force activity. Validate field mappings and tune thresholds with real environment baselines.

## Evidence checklist

- [ ] Re-run against your own Windows lab Security events.
- [ ] Show the original event evidence and the correlated alert.
- [ ] Explain why the later success increases urgency but does not independently prove compromise.
- [ ] Record false-positive hypotheses and how you checked them.
- [ ] Produce your own incident ticket with disposition and escalation rationale.
