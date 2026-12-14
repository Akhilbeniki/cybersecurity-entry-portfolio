# Project 03 — Phishing Email Investigation and IOC Extraction

**Objective:** inspect message metadata, authentication results, sender consistency and embedded links, then write a defensible disposition.

## Run the offline exercise

```bash
python 03-Phishing-Investigation/scripts/analyze_email.py \
  --input 03-Phishing-Investigation/data/sample_phishing.eml \
  --output 03-Phishing-Investigation/output/analysis.json
```

The message is synthetic. It uses reserved `.example` domains and a documentation-only IP. The script performs local parsing only; it does not visit links, resolve domains or submit indicators to third-party services.

## Investigation workflow

1. Preserve the original message as an `.eml` file and record its hash in your own investigation.
2. Review From, Reply-To, Return-Path, Received and Message-ID fields.
3. Interpret SPF, DKIM and DMARC results. These are authentication signals, not a complete verdict on message safety.
4. Extract URLs and domains without opening them.
5. Compare the visible sender identity with authenticated domains and organisational context.
6. Check attachment metadata safely in a controlled environment if attachments exist.
7. Determine whether the recipient interacted with the message and whether credentials or data may be exposed.
8. Record classification, confidence, containment recommendations and escalation path.

## Deliverables

- `output/analysis.json` — locally extracted header summary and IOCs.
- `reports/phishing-case-report.md` — example case report, labelled synthetic.

## Evidence checklist

- [ ] Analyse a safe, authorised training message or your own synthetic message.
- [ ] Capture the raw header and explain each relevant field.
- [ ] Document SPF/DKIM/DMARC interpretation.
- [ ] Extract and defang IOCs in the report; never make a training URL clickable.
- [ ] Record whether any recipient clicked, downloaded or submitted credentials (only if known).
- [ ] Write a clear disposition with confidence and remaining unknowns.
