# Project 01 — Build a Personal SOC Home Lab

**Objective:** build a small, isolated defensive monitoring environment and demonstrate the telemetry-to-investigation workflow.

**Status of this repository:** configuration starter and implementation guide. No Wazuh server or endpoint agent has been installed by this package.

## Learning outcomes

- Explain SIEM architecture and endpoint telemetry.
- Onboard a Windows endpoint and, optionally, an Ubuntu endpoint.
- Collect Windows Security and Sysmon events.
- Test a custom Wazuh rule and understand its limitations.
- Document an alert from detection through disposition.

## Recommended topology

```text
                Host machine (Windows 11)
       +-------------------------------------------+
       |                                           |
       |  Windows endpoint VM                      |
       |  - Windows Security log                    |
       |  - Sysmon                                 |
       |  - Wazuh agent                            |
       |             |                             |
       |             | isolated virtual network   |
       |             v                             |
       |  Ubuntu Server VM                         |
       |  - Wazuh server / indexer / dashboard     |
       |  - Optional Ubuntu Wazuh agent            |
       |                                           |
       +-------------------------------------------+
```

Use a host-only/private virtual network. Keep the lab separate from work systems and production networks. A modest setup often needs substantial RAM and disk; check the current Wazuh requirements before installation and scale down by running one endpoint first. Do not assume your laptop can run every component simultaneously.

## Implementation sequence

1. Read the current Wazuh installation guide and select the supported all-in-one deployment method for your host resources: https://documentation.wazuh.com/current/installation-guide/index.html
2. Create an Ubuntu Server VM and a Windows evaluation VM, or use another explicitly authorised Windows test endpoint.
3. Set the VM network to host-only/private. Take a clean snapshot before installing agents.
4. Install the Wazuh server components using the official instructions. Record exact component versions and installation date.
5. Install the Wazuh agent on Windows using the current official agent guide. Enrol it with the manager and confirm the endpoint appears as active.
6. Install Sysmon from Microsoft's official Sysinternals page: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon. Use a reviewed configuration; document which event channels you collect.
7. Confirm Windows Security and Sysmon events are arriving. Capture a benign logon and process-creation event in the lab.
8. Copy `config/wazuh/local_rules.xml` to the manager's custom rules location as directed by current Wazuh documentation. Validate with `wazuh-logtest` before restarting or loading rules.
9. Review the Sigma examples in `config/sigma/`. They are portable detection logic examples and are not automatically installed into Wazuh.
10. Create one alert investigation record and record at least one false-positive consideration.

## Starter Wazuh rule

`config/wazuh/local_rules.xml` provides a simple Event ID 4625 match. It is intentionally a single-event rule. It does **not** independently establish brute force. Use the Project 02 correlation script or implement and test a proper frequency/correlation rule in your own SIEM.

Wazuh custom rule guidance recommends using custom IDs in the 100000–120000 range and keeping custom rules under `/var/ossec/etc/` rather than modifying the shipped ruleset. See the linked official documentation in the root README.

## Evidence checklist — complete yourself

- [ ] Architecture diagram with your actual VM names, network mode and IPs (private lab only).
- [ ] Screenshot showing the Wazuh manager and active endpoint agent.
- [ ] Screenshot or exported event showing a Windows Security event received centrally.
- [ ] Screenshot or exported event showing a Sysmon event received centrally.
- [ ] Rule test output from `wazuh-logtest`.
- [ ] Alert details, analyst notes, disposition and false-positive reasoning.
- [ ] Tool versions and date of test.

## Acceptance criteria

The project is ready for a resume only when you can demonstrate central collection from at least one endpoint, explain the alert pipeline, test a custom rule, investigate a generated alert and discuss detection gaps. A dashboard screenshot alone is not enough.

## Suggested resume bullet — only after you complete it

- Built an isolated Wazuh-based SOC lab, onboarded Windows endpoint telemetry, validated custom detection logic and documented alert triage with supporting evidence.
