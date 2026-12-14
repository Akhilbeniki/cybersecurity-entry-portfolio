# Phishing Case Report — Synthetic Training Message

**Evidence status:** illustrative analysis of the repository's synthetic email only.

| Field | Example |
|---|---|
| Case ID | LAB-PHISH-001 |
| Subject | Action required: review your payslip |
| Claimed sender | Payroll Support |
| Authentication results in sample header | SPF fail, DKIM none, DMARC fail |
| Extracted URL | `hxxps://payroll-portal[.]example/verify?case=LAB-PHISH-001` |
| Source IP in sample Received header | `198[.]51[.]100[.]23` |
| Initial disposition | Suspicious; quarantine/escalate in a real environment after validation |

## Findings

The sample combines an employment/payroll theme, urgency, a link to a separate domain and a request to provide credentials by email. The supplied Authentication-Results header reports SPF and DMARC failure and no DKIM signature. These findings support suspicion but should be validated against the receiving mail gateway's trusted header and mail-authentication logs.

## Impact and confidence

No recipient interaction data is included. The analyst cannot conclude that a user clicked the link, submitted credentials or suffered account compromise. Confidence is high that this synthetic sample is designed as a phishing exercise; impact is unknown.

## Recommended actions

1. Preserve the original `.eml` and gateway trace.
2. Search mail telemetry for matching message identifiers, sender, subject and URLs.
3. Quarantine matching messages using approved mail-security procedures.
4. Ask the recipient whether they clicked or submitted credentials.
5. If credentials were entered, escalate for identity response, session review and approved credential reset.
6. Block indicators only after validation and with an expiry/review process.

## Analyst limitations

No URL was visited and no third-party reputation lookup was performed. The domains and IP address are reserved documentation examples, not operational indicators.
