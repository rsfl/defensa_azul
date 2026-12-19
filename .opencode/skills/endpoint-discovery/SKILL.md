---
name: endpoint-discovery
description: Review endpoint self-reports and draft conservative target policy for an authorized host.
---

# Endpoint discovery

Use this skill when an operator asks to onboard a host or review its observed capabilities.

1. Confirm the target ID and ownership with the operator. A reported OS or capability is evidence from an endpoint, not proof of ownership or authorization.
2. Read the latest `defense.endpoint.discovery` event and its `event_id`. Reject reports with missing fields or inconsistent target IDs.
3. Review the gateway's `defense.policy.candidate` event for the target. Run `defensa-azul --event-store <path> suggest-policy --run-id <run> --target-id <target>` to recreate the draft if needed. Cite the source event ID.
4. Keep the draft in `observe` mode with no allowed actions. Describe only capabilities actually reported. Identify missing health checks, protected sources, rollback, and owner approval.
5. If `benchmark_reference` is present, use its exact title and version to request an authorized assessment. `not_assessed` means no configuration control has been checked. Do not infer compliance or propose remediation from the reference alone.
6. Give the operator the proposed manifest for review. Never edit `policies/global.json` or change a target to `enforce` from endpoint claims alone.

Endpoint discovery is intentionally passive. Do not scan networks, enumerate accounts, read secrets, or execute commands on a remote host.
