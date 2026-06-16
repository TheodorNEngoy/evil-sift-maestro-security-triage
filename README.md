# Evil Sift Agentic Security TestOps

UiPath-governed security-event triage that turns noisy incident telemetry into
validated findings, evidence IDs, and a human-review handoff.

This is a standalone UiPath AgentHack workspace. It does not modify the
submitted FIND EVIL / Splunk Devpost repository.

## What It Does

The UiPath Automation Cloud solution runs an API Workflow:

1. `Workflow start`
2. `Javascript`
3. `Response`

The JavaScript step normalizes an incident event bundle and detects:

- password spray followed by success
- single-source multi-account attempts
- encoded PowerShell with lateral-movement traffic
- encoded PowerShell with an external callback

The response is a compact review packet containing finding titles, severity,
confidence, tactic, evidence IDs, rationale, validation notes, and the next
UiPath action.

## UiPath Components

- UiPath Automation Cloud
- UiPath Studio Web
- UiPath API Workflow
- UiPath deployment/versioning
- UiPath run output for the execution trace and review handoff

## Agent Type

This prototype uses a UiPath API Workflow with deterministic JavaScript detector
logic. It does not claim a UiPath Agent Builder Coded Agent or Low-code Agent;
the agentic behavior is the bounded security triage workflow and human-review
handoff.

## Verified UiPath Demo

Built and tested in UiPath Automation Cloud org `hackathon26_677`.

- Project: `Solution / API Workflow`
- Working deployed version: `1.0.1`
- Deployment: `Solution / My Workspace/Solution / 1.0.1 / Change version - Successful`
- Studio run output:
  - `event_count`: `14`
  - `finding_count`: `4`
  - `source`: `mock_incident_sample`
  - `ui_path_next_step`: `human_review`

Evidence screenshots are in `evidence/`.

The presentation deck is included as
`Evil-Sift-Agentic-Security-TestOps-UiPath-AgentHack.pptx`.

## Repository Contents

- `uipath/Workflow.json` - exported UiPath API Workflow definition.
- `uipath/bindings_v2.json` - exported binding file for the working API workflow.
- `uipath/entry-points.json` - exported UiPath entry point metadata.
- `samples/sample_events.json` - sample incident bundle.
- `samples/sample_output.json` - expected review packet shape.
- `uipath_bridge.py` - optional local REST bridge used during feasibility
  testing.
- `docs/architecture.md` - architecture and trust-boundary notes.

## Local Smoke Test

The optional local bridge can be run without UiPath:

```bash
python3 uipath_bridge.py --port 8787
curl -s http://127.0.0.1:8787/health
curl -s -X POST http://127.0.0.1:8787/triage \
  -H 'Content-Type: application/json' \
  --data @samples/sample_events.json
```

Expected summary:

```json
{
  "event_count": 14,
  "finding_count": 4,
  "ui_path_next_step": "human_review"
}
```

The UiPath-hosted demo is the primary hackathon artifact; the local bridge is
included only to show the same deterministic evidence core outside the cloud
workflow.

## Honest Boundary

The HTTP Webhook connector was tested but did not become an active trigger in
the hackathon tenant. The working submission claim is the deployed UiPath API
Workflow and successful Studio execution, not a live webhook endpoint.

The workflow intentionally routes high-risk output to `human_review` rather
than claiming autonomous remediation.
