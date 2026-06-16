#!/usr/bin/env python3
"""
Tiny local REST bridge for testing a UiPath-facing Evil Sift integration.

This is intentionally stdlib-only. It imports the submitted Evil Sift engine
from the existing repository, runs triage on posted JSON events, and returns a
compact JSON packet that a UiPath API Workflow or Maestro flow could consume.

Run:
    python3 uipath_bridge.py --port 8787

Smoke test:
    curl -s http://127.0.0.1:8787/health
    curl -s -X POST http://127.0.0.1:8787/triage \
      -H 'content-type: application/json' \
      --data-binary @/path/to/events.json

JSON arrays, objects with an `events` array, and newline-delimited JSON events
are accepted so UiPath can use whichever request shape is easiest.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

EVIL_SIFT_ROOT = Path("/Users/theodornengoy/work/find-evil-2026-06-10")
if str(EVIL_SIFT_ROOT) not in sys.path:
    sys.path.insert(0, str(EVIL_SIFT_ROOT))

from evil_sift_workbench import detect, load_events, validate_findings  # noqa: E402


def _json_response(handler: BaseHTTPRequestHandler, status: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
    handler.send_response(status)
    handler.send_header("content-type", "application/json; charset=utf-8")
    handler.send_header("content-length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _normalize_payload(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict) and isinstance(payload.get("events"), list):
        payload = payload["events"]
    if not isinstance(payload, list):
        raise ValueError("Expected a JSON array of events or an object with an events array")
    events: list[dict[str, Any]] = []
    for index, event in enumerate(payload, start=1):
        if not isinstance(event, dict):
            raise ValueError(f"Event {index} is not a JSON object")
        event = dict(event)
        event.setdefault("id", f"uipath-event-{index}")
        events.append(event)
    return events


def _parse_payload(raw: bytes) -> Any:
    text = raw.decode("utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError as json_error:
        events = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as line_error:
                raise ValueError(
                    f"Request body is neither JSON nor valid JSONL at line {line_number}: "
                    f"{line_error.msg}"
                ) from json_error
        if not events:
            raise ValueError("Request body is empty or not valid JSON")
        return events


def triage_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="evil-sift-uipath-") as temp_dir:
        event_path = Path(temp_dir, "events.jsonl")
        event_path.write_text(
            "".join(json.dumps(event, sort_keys=True) + "\n" for event in events),
            encoding="utf-8",
        )
        loaded = load_events(event_path)

    findings, validation_notes = validate_findings(loaded, detect(loaded))
    return {
        "event_count": len(loaded),
        "finding_count": len(findings),
        "findings": [
            {
                "title": finding.title,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "score": finding.score,
                "tactic": finding.tactic,
                "evidence_ids": finding.evidence_ids,
                "rationale": finding.rationale,
            }
            for finding in findings
        ],
        "validation_notes": validation_notes,
        "ui_path_next_step": "human_review" if findings else "close_clean",
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "EvilSiftUiPathBridge/0.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def do_GET(self) -> None:
        if self.path == "/health":
            _json_response(self, 200, {"ok": True, "service": "evil-sift-uipath-bridge"})
            return
        _json_response(self, 404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path != "/triage":
            _json_response(self, 404, {"error": "not_found"})
            return
        try:
            length = int(self.headers.get("content-length", "0"))
            raw = self.rfile.read(length)
            payload = _parse_payload(raw)
            events = _normalize_payload(payload)
            _json_response(self, 200, triage_events(events))
        except Exception as exc:  # pylint: disable=broad-except
            _json_response(self, 400, {"error": type(exc).__name__, "message": str(exc)})


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"evil-sift-uipath-bridge listening on http://{args.host}:{args.port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
