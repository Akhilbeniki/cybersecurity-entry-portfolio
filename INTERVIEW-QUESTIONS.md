# Interview Demonstration Questions

Use these questions to test whether you understand the projects rather than memorising tool names.

## SOC / SIEM
1. What problem does a SIEM solve, and what does it not solve by itself?
2. Explain the flow from endpoint event generation to collection, parsing, correlation, alerting and investigation.
3. What is the difference between an event, an alert, an incident and a case?
4. How would you tune a noisy rule without hiding genuine activity?
5. What evidence would you preserve before closing an alert?

## Authentication investigation
1. What does Windows Security Event ID 4625 represent?
2. Why is one failed login insufficient to prove brute force?
3. What contextual details would change severity: account privilege, source, time, asset criticality, successful follow-on login?
4. What are plausible benign causes of repeated failures?
5. What containment steps require authorisation and change control?

## Phishing
1. What do SPF, DKIM and DMARC each validate?
2. Why does a `pass` result not prove that a message is safe?
3. How do you distinguish the visible From address from the authenticated sending domain?
4. What is an IOC, and why can an IOC become stale or produce false positives?
5. What would you do if a user clicked a link or entered credentials?

## Network analysis
1. What is the difference between a port scan and normal connection fan-out?
2. What can DNS query patterns suggest, and what else must be checked?
3. What are the limitations of analysing flow metadata without a packet capture?
4. Why can encrypted traffic still yield useful metadata?

## Vulnerability / GRC
1. Why is CVSS not the same as organisational risk?
2. How do exploitability, exposure and asset criticality affect remediation priority?
3. What is the difference between a vulnerability, a threat, a risk and a control?
4. What evidence would an auditor expect for a control's operation?
5. What is a Statement of Applicability, and why should exclusions be justified?
