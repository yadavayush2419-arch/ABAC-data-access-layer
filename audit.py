"""Append-only JSON-lines audit log of every access decision.

Each record carries the full attribute context (who, what, how, from where), the
rules that fired, a per-rule trace and the policy version, so any decision can be
reproduced and explained later. Row values are never written to the log.
"""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from models import AccessRequest, Decision


class AuditLogger:
    def __init__(self, path: Path, *, truncate: bool = False):
        self.path = Path(path)
        self._lock = threading.Lock()
        if truncate:
            self.path.write_text("", encoding="utf-8")

    def log(self, request: AccessRequest, decision: Decision,
            outcome: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "request_id": request.request_id,
            "policy_version": decision.policy_version,
            "decision": decision.effect,
            "reason": decision.reason,
            "matched_rules": decision.matched_rules,
            "subject": request.user.get("id", "unknown"),
            "action": request.action.get("name"),
            "resource": request.resource.get("name"),
            "attributes": {
                "user": request.user,
                "resource": {k: v for k, v in request.resource.items() if k != "columns"},
                "action": request.action,
                "environment": request.environment,
            },
            "obligations": decision.obligations,
            "trace": decision.trace,
            "outcome": outcome or {},
        }
        line = json.dumps(record, default=str)
        with self._lock, self.path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
        return record


def read_audit(path: Path, *, user_id: Optional[str] = None, effect: Optional[str] = None,
               tail: Optional[int] = None) -> List[Dict[str, Any]]:
    """Load audit records, optionally filtered by subject and/or decision."""
    path = Path(path)
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as handle:
        records = [json.loads(line) for line in handle if line.strip()]
    if user_id:
        records = [r for r in records if r["subject"] == user_id]
    if effect:
        records = [r for r in records if r["decision"] == effect]
    return records[-tail:] if tail else records
