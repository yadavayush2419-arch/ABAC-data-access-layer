"""Data access layer: every read, export and write goes through the PDP first.

The layer is the Policy Enforcement Point (PEP). It asks the PDP for a decision,
logs it, and enforces the returned obligations inside the SQL itself, so masked
columns and filtered-out rows never leave the database.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple

from audit import AuditLogger
from catalog import ACTIONS, TABLES
from models import DENY, AccessRequest, Decision
from pdp import PolicyDecisionPoint

MASK = "'***'"

_SEED: Dict[str, List[Tuple]] = {
    "sales_orders": [
        (1, "EMEA", "Widget", 1200), (2, "EMEA", "Gadget", 800), (3, "APAC", "Widget", 950),
        (4, "AMER", "Gizmo", 2100), (5, "EMEA", "Gizmo", 400), (6, "APAC", "Gadget", 640),
    ],
    "customers": [
        (1, "Ana Silva", "ana.silva@example.com", "+351-555-0101", "EMEA"),
        (2, "Ken Sato", "ken.sato@example.com", "+81-555-0102", "APAC"),
        (3, "Lena Fox", "lena.fox@example.com", "+49-555-0103", "EMEA"),
        (4, "Omar Haddad", "omar.haddad@example.com", "+1-555-0104", "AMER"),
    ],
    "employee_salaries": [
        (101, "Priya Nair", "hr", 72000), (102, "Tom Becker", "analytics", 88000),
        (103, "Mia Chen", "finance", 91000), (104, "Luis Ortega", "sales", 79000),
    ],
    "globex_revenue": [("2026-Q1", 5400000), ("2026-Q2", 5900000), ("2026-Q3", 6100000)],
}


class AccessDenied(PermissionError):
    """Raised when the PDP denies a request; carries the full decision for callers."""

    def __init__(self, decision: Decision):
        super().__init__(decision.reason)
        self.decision = decision


@dataclass
class QueryResult:
    columns: List[str]
    rows: List[Tuple]
    decision: Decision


class DataAccessLayer:
    def __init__(self, pdp: PolicyDecisionPoint, audit: AuditLogger,
                 tables: Mapping[str, Dict[str, Any]] = TABLES):
        self._pdp = pdp
        self._audit = audit
        self._tables = tables
        self._db = self._seed(tables)

    @staticmethod
    def _seed(tables: Mapping[str, Dict[str, Any]]) -> sqlite3.Connection:
        db = sqlite3.connect(":memory:", check_same_thread=False)
        for name, meta in tables.items():
            columns = meta["columns"]
            db.execute(f"CREATE TABLE {name} ({', '.join(columns)})")
            placeholders = ", ".join("?" * len(columns))
            db.executemany(f"INSERT INTO {name} VALUES ({placeholders})", _SEED.get(name, []))
        db.commit()
        return db

    # -- public API -------------------------------------------------------- #
    def query(self, user: Mapping[str, Any], table: str, *, action: str = "read",
              env: Optional[Mapping[str, Any]] = None) -> QueryResult:
        """Run a read or export, applying masks, row filters and limits from the decision."""
        if ACTIONS.get(action, {}).get("mutating"):
            raise ValueError(f"'{action}' modifies data; use insert()")
        request, decision = self._authorize(user, table, action, env)
        self._require_allowed(request, decision)
        columns, rows = self._select(table, decision.obligations)
        self._audit.log(request, decision, outcome={"rows_returned": len(rows)})
        return QueryResult(columns, rows, decision)

    def insert(self, user: Mapping[str, Any], table: str, row: Mapping[str, Any], *,
               env: Optional[Mapping[str, Any]] = None) -> QueryResult:
        """Insert one row after a 'write' authorization."""
        request, decision = self._authorize(user, table, "write", env)
        self._require_allowed(request, decision)
        unknown = set(row) - set(self._tables[table]["columns"])
        if unknown:
            raise ValueError(f"unknown columns for {table}: {sorted(unknown)}")
        columns = list(row)
        self._db.execute(
            f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({', '.join('?' * len(columns))})",
            [row[c] for c in columns],
        )
        self._db.commit()
        self._audit.log(request, decision, outcome={"rows_written": 1})
        return QueryResult([], [], decision)

    # -- internals --------------------------------------------------------- #
    def _authorize(self, user, table, action, env) -> Tuple[AccessRequest, Decision]:
        resource = self._tables.get(table)
        action_attrs = ACTIONS.get(action)
        request = AccessRequest(
            user=dict(user),
            resource=resource or {"name": table},
            action=action_attrs or {"name": action},
            environment=dict(env or {}),
        )
        if resource is None:
            return request, Decision(DENY, f"Unknown resource '{table}'")
        if action_attrs is None:
            return request, Decision(DENY, f"Unknown action '{action}'")
        return request, self._pdp.decide(request)

    def _require_allowed(self, request: AccessRequest, decision: Decision) -> None:
        if not decision.allowed:
            self._audit.log(request, decision)
            raise AccessDenied(decision)

    def _select(self, table: str, obligations: List[Dict[str, Any]]) -> Tuple[List[str], List[Tuple]]:
        columns = self._tables[table]["columns"]
        masked: set = set()
        filters: Dict[str, Any] = {}
        limit: Optional[int] = None
        for ob in obligations:
            if ob["type"] == "mask_columns":
                masked.update(ob["columns"])
            elif ob["type"] == "row_filter":
                filters[ob["column"]] = ob["value"]
            elif ob["type"] == "limit_rows":
                limit = ob["max"]

        unknown = masked.union(filters) - set(columns)
        if unknown:  # identifiers are interpolated into SQL, so only known columns are allowed
            raise ValueError(f"obligation references unknown columns: {sorted(unknown)}")

        select_list = ", ".join(f"{MASK} AS {c}" if c in masked else c for c in columns)
        sql = f"SELECT {select_list} FROM {table}"
        params: List[Any] = list(filters.values())
        if filters:
            sql += " WHERE " + " AND ".join(f"{c} = ?" for c in filters)
        sql += " ORDER BY rowid"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)
        return list(columns), self._db.execute(sql, params).fetchall()
