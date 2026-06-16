# Architecture

## Components

- UiPath Automation Cloud hosts the API Workflow.
- `Workflow start` receives the workflow input.
- `Javascript` normalizes event data and produces deterministic findings.
- `Response` returns the review packet to UiPath run output or an API caller.
- Human review is the next action for high-risk findings.

## Data Flow

```text
incident event bundle
  -> UiPath API Workflow
  -> JavaScript detector
  -> validated findings + evidence IDs
  -> Response packet
  -> human_review handoff
```

## Trust Boundary

The workflow avoids autonomous remediation. Suspicious activity is converted
into bounded evidence packets and routed to `human_review`.

The sample data uses documentation-safe IP ranges and synthetic account names.
No production logs, secrets, credentials, customer data, or live SOC telemetry
are required for the demo.

## Current Deployment

- UiPath org: `hackathon26_677`
- Solution: `Solution`
- Project: `API Workflow`
- Version: `1.0.1`
- Deployment status: `Change version - Successful`

## Known Limitation

The HTTP Webhook connector was evaluated but did not create an active trigger in
the current tenant. The working hackathon artifact is the deployed API Workflow.
