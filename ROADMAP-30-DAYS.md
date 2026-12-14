# 30-Day Build and Validation Roadmap

This schedule is designed to turn the repository into evidence of practical ability. A project is not complete merely because the files exist.

| Days | Work | Exit evidence |
|---|---|---|
| 1–2 | Install Python 3.10+; clone/unzip repo; run all offline scripts | Command output and a short lab journal |
| 3–5 | Learn Windows Event Viewer, Security log basics, Sysmon event concepts | Notes explaining Event IDs 4624, 4625 and Sysmon process creation (Event ID 1) |
| 6–9 | Stand up Wazuh in an isolated lab; onboard one Windows endpoint | Architecture screenshot, agent status and received endpoint events |
| 10–12 | Test the Wazuh starter rule and Sigma examples against relevant logs | Rule test notes, alert evidence and false-positive discussion |
| 13–15 | Complete brute-force investigation with your own captured lab events | Your own timeline, source/destination context, triage and incident ticket |
| 16–18 | Analyse the sample phishing case, then analyse a safe training sample | Header analysis, IOCs, authentication interpretation and disposition |
| 19–21 | Review synthetic network flows; capture your own benign lab traffic | Wireshark screenshots, packet/flow observations and detection limitations |
| 22–24 | Run a vulnerability scan only against an intentionally vulnerable local VM | Scanner export, validated findings, risk ranking and remediation retest |
| 25–27 | Complete the mock GRC risk assessment and control evidence mapping | Reviewed asset register, risk treatment decisions and audit checklist |
| 28–29 | Rehearse explaining each project aloud; answer the questions in `INTERVIEW-QUESTIONS.md` | 5–7 minute walkthrough per core project |
| 30 | Clean GitHub repo; replace synthetic-only reports with personal evidence | Public-safe portfolio, accurate resume bullets and known limitations |

## Daily work record

For each session record: date, objective, environment, commands/actions, evidence captured, result, errors, root cause, corrective action and next step. Do not invent results to make a report look complete.
