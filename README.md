# Evil Sift Maestro Security Triage

UiPath Maestro BPMN orchestration for turning noisy security telemetry into a
bounded review packet and an explicit human-review handoff.

This is a standalone UiPath AgentHack workspace. It does not modify the
submitted FIND EVIL / Splunk Devpost repository.

## Track

Track 2 - UiPath Maestro BPMN.

## What It Does

The submission combines two UiPath artifacts:

1. A Maestro Agentic Process BPMN flow:
   `Incident intake -> Run Evil Sift API Workflow -> Human review of security findings -> Review packet created`
2. A supporting UiPath API Workflow that normalizes a synthetic incident bundle
   and returns deterministic findings for analyst review.

The detector identifies:

- password spray followed by success
- single-source multi-account attempts
- encoded PowerShell with lateral-movement traffic
- encoded PowerShell with an external callback

The response packet contains finding titles, severity, confidence, tactic,
evidence IDs, rationale, validation notes, and the next UiPath action.

## UiPath Components

- UiPath Automation Cloud
- UiPath Studio Web
- UiPath Maestro / Agentic Process BPMN
- UiPath API Workflow
- UiPath Orchestrator tenant feed publishing
- UiPath Studio debug output and execution trail

## Agent Type

The main artifact is a Maestro BPMN agentic process with an explicit human task.
The security reasoning component is deterministic rather than autonomous: high
risk findings route to `human_review`, not silent remediation.

## Verified UiPath Demo

Built and tested in UiPath Automation Cloud org `hackathon26_677`.

- Maestro project: `Solution 1 / Agentic Process / Process.bpmn`
- Maestro BPMN debug result: succeeded
- Maestro shared package: `Published v1.0.1` to `Orchestrator Tenant (DefaultTenant)`
- API Workflow project: `Solution / API Workflow`
- API Workflow deployed version: `1.0.1`
- API Workflow run output:
  - `event_count`: `14`
  - `finding_count`: `4`
  - `source`: `mock_incident_sample`
  - `ui_path_next_step`: `human_review`

Evidence screenshots are in `evidence/`.

The presentation deck is included as
`Evil-Sift-Agentic-Security-TestOps-UiPath-AgentHack.pptx`.

## Repository Contents

- `uipath-maestro/Process.bpmn` - exported Maestro BPMN process definition.
- `uipath/Workflow.json` - exported UiPath API Workflow definition.
- `uipath/bindings_v2.json` - exported binding file for the API Workflow.
- `uipath/entry-points.json` - exported UiPath entry point metadata.
- `samples/sample_events.json` - sample incident bundle.
- `samples/sample_output.json` - expected review packet shape.
- `uipath_bridge.py` - optional standalone local REST bridge used during
  feasibility testing.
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

The UiPath-hosted demo is the primary hackathon artifact; the local bridge only
shows the same deterministic evidence core outside the cloud workflow.

## Honest Boundary

The Maestro BPMN process is a hackathon orchestration artifact and the API
Workflow is the executable detector component. This demo does not claim a
production SOC deployment, autonomous remediation, Test Cloud usage, or a live
HTTP Webhook trigger.

The first personal-workspace publish attempt hit the free workspace limit of one
published process. The Maestro process was then successfully published as a
shared package to the Orchestrator tenant feed.
