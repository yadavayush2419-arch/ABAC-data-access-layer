"""Realistic user scenarios shared by the CLI demo and the test suite.

`via` lists the rule ids expected in Decision.matched_rules: the deny rule that
fired, the permit rule(s) that granted access, or () for a default deny.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from catalog import USERS, make_env
from dal import AccessDenied, DataAccessLayer
from models import Decision


@dataclass(frozen=True)
class Scenario:
    id: int
    persona: str
    action: str
    table: str
    expect: str  # "allow" or "deny"
    via: Tuple[str, ...]
    note: str
    env: Dict[str, Any] = field(default_factory=dict)
    row: Optional[Dict[str, Any]] = None  # payload for write scenarios


@dataclass
class Outcome:
    decision: Decision
    rows: List[tuple]


SCENARIOS: Tuple[Scenario, ...] = (
    Scenario(1, "alice", "read", "sales_orders", "allow", ("P-001",),
             "analyst sees only her own region's rows"),
    Scenario(2, "alice", "read", "customers", "allow", ("P-001",),
             "no PII access -> email and phone masked, EMEA rows only"),
    Scenario(3, "alice", "read", "employee_salaries", "deny", (),
             "clearance and department do not qualify -> default deny"),
    Scenario(4, "alice", "export", "sales_orders", "deny", (),
             "not export-approved"),
    Scenario(5, "alice", "read", "customers", "deny", ("D-003",),
             "confidential data from a public network", env={"network": "public"}),
    Scenario(6, "alice", "write", "sales_orders", "deny", (),
             "analytics does not own sales_orders"),
    Scenario(7, "bob", "read", "employee_salaries", "allow", ("P-001",),
             "HR manager with PII access sees unmasked data"),
    Scenario(8, "bob", "read", "employee_salaries", "deny", ("D-003",),
             "restricted data from a public network", env={"network": "public"}),
    Scenario(9, "bob", "read", "employee_salaries", "deny", ("D-002",),
             "restricted data without MFA", env={"mfa": False}),
    Scenario(10, "bob", "write", "employee_salaries", "allow", ("P-004",),
             "owning department writes with MFA",
             row={"emp_id": 105, "name": "New Hire", "department": "hr", "salary": 65000}),
    Scenario(11, "carol", "read", "sales_orders", "allow", ("P-002",),
             "partner sees shared table, limited to 3 rows"),
    Scenario(12, "carol", "read", "sales_orders", "deny", (),
             "partner outside business hours", env={"hour": 22}),
    Scenario(13, "carol", "read", "customers", "deny", (),
             "table is not shared with the partner"),
    Scenario(14, "dave", "read", "sales_orders", "deny", (),
             "cross-tenant access"),
    Scenario(15, "dave", "read", "globex_revenue", "allow", ("P-001",),
             "same user, own tenant's data"),
    Scenario(16, "erin", "read", "sales_orders", "deny", ("D-001",),
             "suspended account"),
    Scenario(17, "grace", "export", "sales_orders", "allow", ("P-003",),
             "export-approved finance analyst"),
    Scenario(18, "grace", "export", "sales_orders", "deny", ("D-004",),
             "bulk export from a public network", env={"network": "public"}),
)


def run_scenario(dal: DataAccessLayer, scenario: Scenario) -> Outcome:
    user = USERS[scenario.persona]
    env = make_env(**scenario.env)
    try:
        if scenario.action == "write":
            result = dal.insert(user, scenario.table, scenario.row, env=env)
        else:
            result = dal.query(user, scenario.table, action=scenario.action, env=env)
    except AccessDenied as denied:
        return Outcome(denied.decision, [])
    return Outcome(result.decision, result.rows)
