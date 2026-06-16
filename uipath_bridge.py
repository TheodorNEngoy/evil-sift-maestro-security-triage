#!/usr/bin/env python3
"""
Tiny local REST bridge for testing a UiPath-facing Evil Sift integration.

This is intentionally stdlib-only and standalone. It mirrors the detector shape
used in the UiPath API Workflow, runs triage on posted JSON events, and returns
a compact JSON packet that a UiPath API Workflow or Maestro flow could consume.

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
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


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


def _group_by(events: list[dict[str, Any]], field: str) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        value = event.get(field)
        if value is None:
            continue
        grouped.setdefault(str(value), []).append(event)
    return grouped


def triage_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []

    by_user = _group_by(events, "user")
    for user, user_events in by_user.items():
        failures = [event for event in user_events if event.get("event_type") == "auth_failure"]
        success = next((event for event in user_events if event.get("event_type") == "auth_success"), None)
        if len(failures) >= 5 and success:
            evidence_ids = [event["id"] for event in failures[:5] if "id" in event]
            if "id" in success:
                evidence_ids.append(success["id"])
            findings.append(
                {
                    "title": f"Password-spray followed by successful login for {user}",
                    "severity": "high",
                    "confidence": "high",
                    "tactic": "Credential Access",
                    "score": 92,
                    "evidence_ids": evidence_ids,
                    "rationale": (
                        "Multiple failed logins were followed by a successful login "
                        "for the same account."
                    ),
                }
            )

    by_source = _group_by(events, "src_ip")
    for source, source_events in by_source.items():
        failures = [event for event in source_events if event.get("event_type") == "auth_failure"]
        accounts = {str(event.get("user")) for event in failures if event.get("user") is not None}
        if len(accounts) >= 4:
            findings.append(
                {
                    "title": f"Single source attempted multiple accounts ({source})",
                    "severity": "medium",
                    "confidence": "high",
                    "tactic": "Credential Access",
                    "score": 78,
                    "evidence_ids": [event["id"] for event in failures if "id" in event],
                    "rationale": "One source IP attempted several user accounts in a short sequence.",
                }
            )

    encoded_shell = next(
        (
            event
            for event in events
            if event.get("event_type") == "process"
            and re.search(r"powershell\.exe.*-enc", str(event.get("command", "")), re.IGNORECASE)
        ),
        None,
    )
    lateral = [
        event
        for event in events
        if event.get("event_type") == "network" and str(event.get("dst_port")) in {"445", "5985"}
    ]
    external = next(
        (
            event
            for event in events
            if event.get("event_type") in {"network", "zeek_conn"}
            and event.get("dst_ip")
            and not str(event.get("dst_ip")).startswith("10.")
        ),
        None,
    )

    if encoded_shell and lateral:
        findings.append(
            {
                "title": (
                    "Suspicious command execution with lateral-movement traffic on "
                    f"{encoded_shell.get('host', 'unknown-host')}"
                ),
                "severity": "high",
                "confidence": "medium",
                "tactic": "Lateral Movement",
                "score": 86,
                "evidence_ids": [
                    event["id"] for event in [encoded_shell, *lateral] if "id" in event
                ],
                "rationale": "Encoded PowerShell was followed by SMB/WinRM-style internal traffic.",
            }
        )

    if encoded_shell and external:
        findings.append(
            {
                "title": (
                    "Suspicious command followed by external callback on "
                    f"{encoded_shell.get('host', 'unknown-host')}"
                ),
                "severity": "high",
                "confidence": "medium",
                "tactic": "Command and Control",
                "score": 84,
                "evidence_ids": [
                    event["id"] for event in [encoded_shell, external] if "id" in event
                ],
                "rationale": "Encoded shell activity was followed by an outbound external TLS session.",
            }
        )

    return {
        "event_count": len(events),
        "finding_count": len(findings),
        "findings": findings,
        "validation_notes": [
            "Standalone bridge produced deterministic findings matching the UiPath detector shape."
        ],
        "ui_path_next_step": "human_review" if findings else "close_clean",
        "source": "local_bridge",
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
