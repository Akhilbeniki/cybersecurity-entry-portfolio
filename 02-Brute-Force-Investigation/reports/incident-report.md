# Incident Report — Authentication Failure Burst

**Evidence status:** illustrative analysis of synthetic lab events only. Replace with results from your own authorised lab before presenting as a completed investigation.

| Field | Example value |
|---|---|
| Case ID | LAB-AUTH-001 |
| Severity | High for triage; final severity requires context |
| Affected asset | WIN-LAB-01 |
| Account | administrator (fictional lab account) |
| Source | 198.51.100.23 (documentation-only address) |
| Observation | Six failed logons within approximately 35 seconds, followed by a successful logon from the same synthetic source/account |
| Detection | Local correlation script; threshold 5 failures within 5 minutes |

## Executive summary

The synthetic dataset contains a concentrated sequence of failed network logons for a privileged-looking account followed by a successful logon from the same source. This combination warrants prompt validation. The data does not prove the identity of the source operator or that the successful logon was unauthorised.

## Evidence and timeline

- 09:12:01–09:12:36 IST: six Event ID 4625 records for the same account, host and source.
- 09:13:02 IST: Event ID 4624 for the same account, host and source.
- A separate service-account pair of failures remains below the configured threshold.

## Assessment

**Initial hypothesis:** repeated authentication attempts may indicate credential guessing or automated retry behaviour.

**Confidence:** moderate for suspicious authentication activity; insufficient to conclude account compromise without source attribution, account context, authentication method, logon details and corroborating telemetry.

**False-positive hypotheses:** stale credentials, misconfigured service, authorised admin activity, test automation or NAT/VPN aggregation.

## Recommended response

1. Validate account ownership, privilege and expected activity with the system owner.
2. Review adjacent successful/failed logons, source device, VPN, endpoint and identity-provider telemetry.
3. Preserve relevant events and timestamps.
4. Escalate to the identity/security owner. Apply account disablement, session revocation or credential reset only under approved incident procedures.
5. Review MFA coverage and service-account credential management.

## Closure criteria

Close only after the source and account activity are explained, impact is assessed, evidence is retained and any corrective actions are assigned. Document unresolved uncertainty.
