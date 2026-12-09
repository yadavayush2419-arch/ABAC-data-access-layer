"""Attribute sources (a stand-in for the Policy Information Point).

In production, user attributes come from the identity provider, resource
attributes from the data catalog and environment attributes from the request
context. Here they are static dictionaries so the demo is self-contained.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

# Sensitivity ladder: public=0, internal=1, confidential=2, restricted=3
ACTIONS: Dict[str, Dict[str, Any]] = {
    "read": {"name": "read", "mutating": False, "bulk": False},
    "export": {"name": "export", "mutating": False, "bulk": True},
    "write": {"name": "write", "mutating": True, "bulk": False},
}

DEFAULT_ENV: Dict[str, Any] = {"hour": 10, "network": "corp", "mfa": True}


def make_env(**overrides: Any) -> Dict[str, Any]:
    """A request environment: sensible office-hours defaults plus overrides."""
    return {**DEFAULT_ENV, **overrides}


def _table(name: str, tenant: str, sensitivity: int, columns: List[str], *, departments: List[str],
           owner_department: str, pii_columns: Optional[List[str]] = None,
           shared_with: Optional[List[str]] = None, row_scope_column: Optional[str] = None) -> Dict[str, Any]:
    attrs: Dict[str, Any] = {
        "name": name,
        "tenant": tenant,
        "sensitivity": sensitivity,
        "columns": columns,
        "departments": departments,
        "owner_department": owner_department,
        "pii_columns": pii_columns or [],
        "shared_with": shared_with or [],
    }
    if row_scope_column:
        attrs["row_scope_column"] = row_scope_column
    return attrs


TABLES: Dict[str, Dict[str, Any]] = {t["name"]: t for t in (
    _table("sales_orders", "acme", 1, ["order_id", "region", "product", "amount"],
           departments=["analytics", "sales", "finance"], owner_department="sales",
           shared_with=["partner-corp"], row_scope_column="region"),
    _table("customers", "acme", 2, ["customer_id", "name", "email", "phone", "region"],
           departments=["analytics", "sales", "support"], owner_department="support",
           pii_columns=["email", "phone"], row_scope_column="region"),
    _table("employee_salaries", "acme", 3, ["emp_id", "name", "department", "salary"],
           departments=["hr"], owner_department="hr", pii_columns=["name"]),
    _table("globex_revenue", "globex", 2, ["quarter", "revenue"],
           departments=["analytics", "finance"], owner_department="finance"),
)}


def _user(user_id: str, tenant: str, department: str, clearance: int, **extra: Any) -> Dict[str, Any]:
    return {
        "id": user_id, "tenant": tenant, "department": department, "clearance": clearance,
        "status": "active", "user_type": "employee", "pii_access": False,
        "export_approved": False, "data_scope": "all", **extra,
    }


USERS: Dict[str, Dict[str, Any]] = {u["id"]: u for u in (
    # Regional analyst: region-scoped rows, PII masked, no export rights.
    _user("alice", "acme", "analytics", 2, data_scope="region", region="EMEA"),
    # HR manager: restricted clearance, PII access, export-approved.
    _user("bob", "acme", "hr", 3, pii_access=True, export_approved=True),
    # External partner: shared low-sensitivity data only.
    _user("carol", "partner-corp", "external", 1, user_type="partner"),
    # Analyst of a different tenant.
    _user("dave", "globex", "analytics", 2),
    # Suspended account.
    _user("erin", "acme", "analytics", 2, status="suspended", data_scope="region", region="EMEA"),
    # Finance analyst with export approval but no PII access.
    _user("grace", "acme", "finance", 2, export_approved=True),
)}
