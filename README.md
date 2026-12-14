# Cybersecurity Entry-Level Portfolio — SOC Analyst Track

**Portfolio status:** lab blueprint + working offline exercises + synthetic evidence. This repository is not proof that a live SOC, SIEM, endpoint or vulnerability scanner has been deployed. Complete the hands-on tasks and replace the clearly labelled synthetic evidence with your own screenshots and test results before listing the work as completed experience.

## What is included

| Project | Focus | Included now |
|---|---|---|
| 01 — SOC home lab | Wazuh SIEM, endpoint telemetry, detection engineering | Architecture, deployment checklist, a starter Wazuh rule, Sigma examples |
| 02 — Brute-force investigation | Authentication log analysis and alert triage | Synthetic JSONL events, Python detector, sample output and incident report |
| 03 — Phishing investigation | Email header review and IOC extraction | Synthetic .eml, Python analyser, sample output and case report |
| 04 — Network traffic analysis | Flow review, scan and beacon triage | Synthetic flow CSV, Python analyser, sample output and investigation report |
| 05 — Vulnerability management | Finding prioritisation and remediation tracking | Synthetic scan export, prioritisation script, output and remediation report |
| 06 — ISO 27001 / GRC simulation | Asset inventory, risk assessment, control evidence and audit | Mock ISMS records, risk register, control map and audit checklist |

## Start here

1. Read [ROADMAP-30-DAYS.md](ROADMAP-30-DAYS.md).
2. Run the offline exercises in Projects 02–05. They require Python 3.10+ and no network access.
3. Read Project 01 and deploy the SOC lab only in an isolated virtual network you control.
4. Complete the evidence checklist in each project. Do not claim live deployment until you have performed it.
5. Replace the sample reports with your own observations, screenshots, timestamps and test results.

## Safety boundaries

- All included telemetry, email, network flow and vulnerability data is synthetic and explicitly labelled as such.
- Use only systems, accounts and networks you own or are explicitly authorised to test.
- Keep vulnerable virtual machines on a host-only or otherwise isolated network. Do not bridge an intentionally vulnerable VM to the public internet.
- The scripts in this repository analyse local sample files; they do not exploit systems, send traffic, scan public IPs or contact IOC-reputation services.
- Domains under .example and IP ranges such as 192.0.2.0/24 and 198.51.100.0/24 are documentation examples, not live indicators.

## Suggested GitHub presentation

Repository description: `Hands-on defensive cybersecurity portfolio: SIEM lab, authentication triage, phishing analysis, network investigations, vulnerability management and ISO 27001 risk documentation.`

Pin Projects 01, 02 and 03 first. Add screenshots only after you have personally reproduced the exercises. Keep a `Lab-notes.md` with the date, tool versions, what you tried, what failed and how you corrected it.

## Official documentation

- Wazuh installation guide: https://documentation.wazuh.com/current/installation-guide/index.html
- Wazuh custom rules: https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html
- Wazuh rule syntax: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
- Sigma specification: https://github.com/SigmaHQ/sigma-specification
- Microsoft Sysmon overview: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- MITRE ATT&CK: https://attack.mitre.org/
- Greenbone Community Documentation: https://greenbone.github.io/docs/
- NIST Cybersecurity Framework: https://www.nist.gov/cyberframework
- ISO overview: https://www.iso.org/standard/27001

## Disclaimer

This is a learning portfolio, not a certification, audit opinion, penetration-test report or claim of ISO 27001 conformity. Confirm software prerequisites and current vendor instructions before installing tools. The example risk score in Project 05 is a transparent prioritisation heuristic, not the official CVSS formula.
