"""Policy Decision Point (PDP): evaluates ABAC requests against declarative policies.

Semantics
---------
* Policies are data (policies.json), not code: a rule is a list of attribute
  conditions that must ALL hold (logical AND) plus an effect (permit / deny).
* Combining algorithm: deny-overrides with default deny. Deny rules are checked
  first and the first match ends evaluation; otherwise at least one permit rule
  must match, or the request is denied.
* Fail closed: a missing attribute makes positive conditions (eq, gte, in, ...)
  false and negative ones (ne, not_in) true, so a gap in the data can only ever
  lead to a deny, never to an accidental permit.
* Permit rules may attach obligations (mask columns, row filters, row limits)
  that the data layer must enforce. Obligations that cannot be resolved turn
  the decision into a deny.
"""
from __future__ import annotations

import hashlib
import json
import operator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from models import ALLOW, DENY, AccessRequest, Decision

MISSING = object()

_COMPARE = {
    "eq": operator.eq,
    "ne": operator.ne,
    "lt": operator.lt,
    "lte": operator.le,
    "gt": operator.gt,
    "gte": operator.ge,
    "in": lambda left, right: left in right,
    "not_in": lambda left, right: left not in right,
}
_NEGATIVE_OPS = frozenset({"ne", "not_in"})
_NAMESPACES = frozenset({"user", "resource", "action", "env"})
_OBLIGATION_FIELDS = {
    "mask_columns": ("columns_from",),
    "row_filter": ("column_from", "value_from"),
    "limit_rows": ("max",),
}


class PolicyError(ValueError):
    """Raised when a policy document is malformed."""


class ObligationError(Exception):
    """Raised when a permit's obligations cannot be resolved from the request."""


# --------------------------------------------------------------------------- #
# Condition evaluation
# --------------------------------------------------------------------------- #
def resolve(path: str, context: Mapping[str, Mapping[str, Any]]) -> Any:
    """Look up 'namespace.key' in the request context; MISSING if absent."""
    namespace, _, key = path.partition(".")
    return context.get(namespace, {}).get(key, MISSING)


def evaluate_condition(cond: Mapping[str, Any], context: Mapping[str, Mapping[str, Any]]) -> bool:
    left = resolve(cond["attr"], context)
    op = cond["op"]
    if op == "exists":
        return left is not MISSING
    right = resolve(cond["ref"], context) if "ref" in cond else cond["value"]
    if left is MISSING or right is MISSING:
        return op in _NEGATIVE_OPS
    try:
        return bool(_COMPARE[op](left, right))
    except TypeError:  # e.g. comparing a string with a number
        return op in _NEGATIVE_OPS


def describe_condition(cond: Mapping[str, Any]) -> str:
    if cond["op"] == "exists":
        return f"{cond['attr']} exists"
    rhs = cond["ref"] if "ref" in cond else json.dumps(cond["value"])
    return f"{cond['attr']} {cond['op']} {rhs}"


# --------------------------------------------------------------------------- #
# Policy model and validation
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Rule:
    id: str
    effect: str  # "permit" or "deny"
    description: str
    actions: frozenset
    conditions: Tuple[Mapping[str, Any], ...]
    obligations: Tuple[Mapping[str, Any], ...] = ()

    def applies_to(self, action: str) -> bool:
        return "*" in self.actions or action in self.actions

    def first_failed_condition(self, context) -> Optional[Mapping[str, Any]]:
        """Return the first condition that does not hold, or None if the rule matches."""
        for cond in self.conditions:
            if not evaluate_condition(cond, context):
                return cond
        return None


def _validate_condition(cond: Any, rule_id: str) -> None:
    if not isinstance(cond, dict) or "attr" not in cond or "op" not in cond:
        raise PolicyError(f"{rule_id}: condition needs 'attr' and 'op': {cond!r}")
    if cond["attr"].partition(".")[0] not in _NAMESPACES:
        raise PolicyError(f"{rule_id}: unknown attribute namespace in '{cond['attr']}'")
    op = cond["op"]
    if op == "exists":
        return
    if op not in _COMPARE:
        raise PolicyError(f"{rule_id}: unknown operator '{op}'")
    if ("value" in cond) == ("ref" in cond):
        raise PolicyError(f"{rule_id}: condition needs exactly one of 'value' or 'ref'")


def _expand_obligations(raw: Sequence[Any], templates: Mapping[str, Any], rule_id: str) -> Tuple[Mapping[str, Any], ...]:
    expanded: List[Mapping[str, Any]] = []
    for item in raw:
        expanded.extend(templates[item] if isinstance(item, str) and item in templates else [item])
    for ob in expanded:
        if not isinstance(ob, dict) or ob.get("type") not in _OBLIGATION_FIELDS:
            raise PolicyError(f"{rule_id}: invalid obligation {ob!r}")
        missing = [f for f in _OBLIGATION_FIELDS[ob["type"]] if f not in ob]
        if missing:
            raise PolicyError(f"{rule_id}: obligation '{ob['type']}' is missing {missing}")
        for cond in ob.get("when", ()):
            _validate_condition(cond, rule_id)
    return tuple(expanded)


def parse_rule(raw: Mapping[str, Any], templates: Mapping[str, Any]) -> Rule:
    rule_id = raw.get("id", "<unnamed>")
    for key in ("id", "effect", "actions", "conditions"):
        if key not in raw:
            raise PolicyError(f"{rule_id}: missing '{key}'")
    if raw["effect"] not in ("permit", "deny"):
        raise PolicyError(f"{rule_id}: effect must be 'permit' or 'deny'")
    for cond in raw["conditions"]:
        _validate_condition(cond, rule_id)
    return Rule(
        id=raw["id"],
        effect=raw["effect"],
        description=raw.get("description", ""),
        actions=frozenset(raw["actions"]),
        conditions=tuple(raw["conditions"]),
        obligations=_expand_obligations(raw.get("obligations", ()), templates, rule_id),
    )


# --------------------------------------------------------------------------- #
# The PDP
# --------------------------------------------------------------------------- #
class PolicyDecisionPoint:
    def __init__(self, rules: Sequence[Rule], version: str = "inline"):
        ids = [r.id for r in rules]
        if len(ids) != len(set(ids)):
            raise PolicyError("duplicate rule ids")
        self._rules = tuple(rules)
        self.version = version
        self._by_effect_action: Dict[Tuple[str, str], Tuple[Rule, ...]] = {}

    # -- construction ------------------------------------------------------ #
    @classmethod
    def from_document(cls, document: Mapping[str, Any], version: str = "inline") -> "PolicyDecisionPoint":
        templates = document.get("obligation_templates", {})
        return cls([parse_rule(raw, templates) for raw in document["rules"]], version)

    @classmethod
    def from_file(cls, path: Path) -> "PolicyDecisionPoint":
        text = Path(path).read_text(encoding="utf-8")
        version = hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]
        return cls.from_document(json.loads(text), version)

    @property
    def rules(self) -> Tuple[Rule, ...]:
        return self._rules

    # -- evaluation -------------------------------------------------------- #
    def _applicable(self, effect: str, action: str) -> Tuple[Rule, ...]:
        """Rules of one effect that target an action (memoised: policies are static)."""
        key = (effect, action)
        if key not in self._by_effect_action:
            self._by_effect_action[key] = tuple(
                r for r in self._rules if r.effect == effect and r.applies_to(action)
            )
        return self._by_effect_action[key]

    def decide(self, request: AccessRequest) -> Decision:
        context = request.context()
        action = request.action.get("name", "")
        trace: List[Dict[str, Any]] = []

        def evaluate(rule: Rule) -> bool:
            failed = rule.first_failed_condition(context)
            trace.append({
                "rule": rule.id,
                "effect": rule.effect,
                "matched": failed is None,
                "failed_condition": describe_condition(failed) if failed else None,
            })
            return failed is None

        for rule in self._applicable("deny", action):
            if evaluate(rule):
                return Decision(DENY, f"Denied by {rule.id}: {rule.description}",
                                [rule.id], [], trace, self.version)

        permits = [rule for rule in self._applicable("permit", action) if evaluate(rule)]
        if not permits:
            return Decision(DENY, "No permit rule matched (default deny)", [], [], trace, self.version)

        permit_ids = [rule.id for rule in permits]
        try:
            obligations = self._resolve_obligations(permits, context)
        except ObligationError as exc:
            return Decision(DENY, f"Denied: {exc}", permit_ids, [], trace, self.version)
        return Decision(ALLOW, f"Permitted by {', '.join(permit_ids)}", permit_ids,
                        obligations, trace, self.version)

    # -- obligations ------------------------------------------------------- #
    @staticmethod
    def _require(path: str, context) -> Any:
        value = resolve(path, context)
        if value is MISSING:
            raise ObligationError(f"cannot resolve obligation attribute '{path}'")
        return value

    def _resolve_obligations(self, permits: Sequence[Rule], context) -> List[Dict[str, Any]]:
        """Merge obligations of all matching permits into their strictest combination."""
        masked: set = set()
        filters: Dict[str, Any] = {}
        limits: List[int] = []
        for rule in permits:
            for ob in rule.obligations:
                if not all(evaluate_condition(c, context) for c in ob.get("when", ())):
                    continue
                kind = ob["type"]
                if kind == "mask_columns":
                    masked.update(self._require(ob["columns_from"], context))
                elif kind == "row_filter":
                    column = self._require(ob["column_from"], context)
                    value = self._require(ob["value_from"], context)
                    if filters.setdefault(column, value) != value:
                        raise ObligationError(f"conflicting row filters on '{column}'")
                else:  # limit_rows
                    limits.append(int(ob["max"]))

        resolved: List[Dict[str, Any]] = []
        if masked:
            resolved.append({"type": "mask_columns", "columns": sorted(masked)})
        resolved.extend({"type": "row_filter", "column": c, "value": v} for c, v in sorted(filters.items()))
        if limits:
            resolved.append({"type": "limit_rows", "max": min(limits)})
        return resolved
