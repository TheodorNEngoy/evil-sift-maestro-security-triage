# Architecture

## Components

- UiPath Maestro / Agentic Process hosts the BPMN orchestration:
  `Incident intake -> Run Evil Sift API Workflow -> Human review of security findings -> Review packet created`.
- UiPath API Workflow hosts the deterministic detector:
  `Workflow start -> Javascript -> Response`.
- The JavaScript step normalizes event data and produces findings with severity,
  confidence, tactic, evidence IDs, rationale, and validation notes.
- Human review is the next action for high-risk findings.

## Data Flow

```text
synthetic incident event bundle
  -> UiPath API Workflow detector
  -> validated findings + evidence IDs
  -> review packet
  -> Maestro BPMN human-review handoff
  -> review packet created
```

## Trust Boundary

The workflow avoids autonomous remediation. Suspicious activity is converted
into bounded evidence packets and routed to `human_review`.

The sample data uses documentation-safe IP ranges and synthetic account names.
No production logs, secrets, credentials, customer data, or live SOC telemetry
are required for the demo.

## Current UiPath State

- UiPath org: `hackathon26_677`
- Maestro project: `Solution 1 / Agentic Process / Process.bpmn`
- Maestro debug result: succeeded
- Maestro package: `Published v1.0.1` to `Orchestrator Tenant (DefaultTenant)`
- API Workflow project: `Solution / API Workflow`
- API Workflow version: `1.0.1`
- API Workflow deployment status: `Change version - Successful`

## Known Limitations

- The HTTP Webhook connector was evaluated but did not create an active trigger
  in the current tenant.
- Test Manager loaded in the tenant, but project creation was blocked by missing
  Test Manager licensing.
- The first Maestro publish attempt to the personal workspace failed because the
  free workspace had a one-published-process limit. Publishing to the shared
  Orchestrator tenant feed succeeded.
