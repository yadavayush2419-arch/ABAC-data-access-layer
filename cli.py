"""Command-line demo for the ABAC data access layer.

    python cli.py demo                         run all scenarios and show decisions
    python cli.py matrix [--action read]       persona x table access matrix
    python cli.py query --user alice --table customers --explain
    python cli.py audit [--user bob] [--decision deny]
    python cli.py policies                     list the loaded policy rules
"""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, List, Sequence, Tuple

from audit import AuditLogger, read_audit
from catalog import ACTIONS, TABLES, USERS, make_env
from dal import AccessDenied, DataAccessLayer
from models import AccessRequest, Decision
from pdp import PolicyDecisionPoint
from scenarios import SCENARIOS, run_scenario

POLICY_FILE = Path(__file__).with_name("policies.json")
DEFAULT_AUDIT_LOG = Path("audit.log")


def build_layer(audit_path: Path, truncate: bool = False) -> Tuple[DataAccessLayer, PolicyDecisionPoint]:
    pdp = PolicyDecisionPoint.from_file(POLICY_FILE)
    return DataAccessLayer(pdp, AuditLogger(audit_path, truncate=truncate)), pdp


# --------------------------------------------------------------------------- #
# Formatting helpers
# --------------------------------------------------------------------------- #
def describe_obligations(obligations: Sequence[dict]) -> str:
    parts = []
    for ob in obligations:
        if ob["type"] == "mask_columns":
            parts.append("mask(" + ",".join(ob["columns"]) + ")")
        elif ob["type"] == "row_filter":
            parts.append(f"filter({ob['column']}={ob['value']})")
        else:
            parts.append(f"limit({ob['max']})")
    return " ".join(parts)


def format_env(env: dict) -> str:
    return f"{env['network']}/{'mfa' if env['mfa'] else 'no-mfa'}/{env['hour']:02d}h"


def print_table(columns: Sequence[str], rows: Sequence[Sequence[Any]]) -> None:
    widths = [max(len(str(v)) for v in (col, *(row[i] for row in rows))) for i, col in enumerate(columns)]

    def fmt(values: Sequence[Any]) -> str:
        return "  ".join(str(v).ljust(w) for v, w in zip(values, widths))

    print(fmt(columns))
    print(fmt(["-" * w for w in widths]))
    for row in rows:
        print(fmt(row))


def print_decision(decision: Decision, explain: bool) -> None:
    print(f"[{decision.effect.upper()}] {decision.reason}  (policy {decision.policy_version})")
    if decision.obligations:
        print("  obligations:", describe_obligations(decision.obligations))
    if explain:
        for step in decision.trace:
            verdict = "MATCH" if step["matched"] else f"no match: {step['failed_condition']}"
            print(f"  trace {step['rule']} ({step['effect']}): {verdict}")


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
def cmd_demo(args: argparse.Namespace) -> int:
    dal, _ = build_layer(args.audit_log, truncate=True)
    passed = 0
    print(f"{'#':>2}  {'result':<7} {'persona':<6} {'action':<6} {'table':<17} {'env':<14} detail")
    print("-" * 100)
    for sc in SCENARIOS:
        outcome = run_scenario(dal, sc)
        decision = outcome.decision
        as_expected = sc.expect == decision.effect and set(sc.via) == set(decision.matched_rules)
        passed += as_expected
        detail = (f"rows={len(outcome.rows)} {describe_obligations(decision.obligations)}".strip()
                  if decision.allowed else decision.reason)
        print(f"{sc.id:>2}  [{decision.effect.upper():<5}] {sc.persona:<6} {sc.action:<6} "
              f"{sc.table:<17} {format_env(make_env(**sc.env)):<14} {detail}")
        print(f"      - {sc.note}" + ("" if as_expected else "   <-- UNEXPECTED RESULT"))
    print("-" * 100)
    print(f"{passed}/{len(SCENARIOS)} scenarios behaved as expected. Audit log: {args.audit_log}")
    return 0 if passed == len(SCENARIOS) else 1


def cmd_matrix(args: argparse.Namespace) -> int:
    _, pdp = build_layer(args.audit_log)
    tables = list(TABLES)
    env = make_env()
    print(f"Action '{args.action}' under default environment ({format_env(env)}); "
          "'+' = allowed with obligations (masking / row scope / limit)\n")
    print(f"{'':<8}" + "".join(f"{t:<20}" for t in tables))
    for user in USERS.values():
        cells: List[str] = []
        for table in tables:
            decision = pdp.decide(AccessRequest(user, TABLES[table], ACTIONS[args.action], env))
            cells.append(("ALLOW+" if decision.obligations else "ALLOW") if decision.allowed else "deny")
        print(f"{user['id']:<8}" + "".join(f"{c:<20}" for c in cells))
    return 0


def cmd_query(args: argparse.Namespace) -> int:
    dal, _ = build_layer(args.audit_log)
    env = make_env(hour=args.hour, network=args.network, mfa=args.mfa)
    try:
        result = dal.query(USERS[args.user], args.table, action=args.action, env=env)
    except AccessDenied as denied:
        print_decision(denied.decision, args.explain)
        return 1
    print_decision(result.decision, args.explain)
    print()
    print_table(result.columns, result.rows)
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    records = read_audit(args.audit_log, user_id=args.user, effect=args.decision, tail=args.tail)
    if not records:
        print("No audit records found (run 'demo' or 'query' first).")
        return 0
    for rec in records:
        rules = ",".join(rec["matched_rules"]) or "-"
        print(f"{rec['timestamp'][:23]} {rec['request_id']} {rec['decision'].upper():<5} "
              f"{rec['subject']:<6} {rec['action']:<6} {rec['resource']:<17} rules={rules:<6} | {rec['reason']}")
    print(f"\n{len(records)} record(s) from {args.audit_log}")
    return 0


def cmd_policies(args: argparse.Namespace) -> int:
    _, pdp = build_layer(args.audit_log)
    print(f"Policy version {pdp.version}, deny-overrides, default deny\n")
    for rule in pdp.rules:
        print(f"{rule.id}  {rule.effect:<6} {','.join(sorted(rule.actions)):<7} {rule.description}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="ABAC secure data access layer demo")
    parser.add_argument("--audit-log", type=Path, default=DEFAULT_AUDIT_LOG, help="audit log path")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("demo", help="run every scenario").set_defaults(func=cmd_demo)

    matrix = sub.add_parser("matrix", help="persona x table access matrix")
    matrix.add_argument("--action", choices=sorted(ACTIONS), default="read")
    matrix.set_defaults(func=cmd_matrix)

    query = sub.add_parser("query", help="run a single request")
    query.add_argument("--user", required=True, choices=sorted(USERS))
    query.add_argument("--table", required=True)
    query.add_argument("--action", choices=["read", "export"], default="read")
    query.add_argument("--hour", type=int, default=10)
    query.add_argument("--network", default="corp", help="corp, vpn or public")
    query.add_argument("--no-mfa", dest="mfa", action="store_false", help="simulate a login without MFA")
    query.add_argument("--explain", action="store_true", help="print per-rule evaluation trace")
    query.set_defaults(func=cmd_query)

    audit = sub.add_parser("audit", help="inspect the audit log")
    audit.add_argument("--user")
    audit.add_argument("--decision", choices=["allow", "deny"])
    audit.add_argument("--tail", type=int, default=20)
    audit.set_defaults(func=cmd_audit)

    sub.add_parser("policies", help="list policy rules").set_defaults(func=cmd_policies)
    return parser


def main(argv: Sequence[str] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        args = parser.parse_args(["demo", *(argv or [])])
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
