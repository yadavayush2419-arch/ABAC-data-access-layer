"""Core data structures shared by the PDP, the data layer and the audit log."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List

Attributes = Dict[str, Any]

ALLOW = "allow"
DENY = "deny"


@dataclass(frozen=True)
class AccessRequest:
    """One authorization question: may <user> perform <action> on <resource> in <environment>?

    All four parts are plain attribute dictionaries, so policies never depend on
    hard-coded roles -- only on whatever attributes the platform supplies.
    """

    user: Attributes
    resource: Attributes
    action: Attributes
    environment: Attributes
    request_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def context(self) -> Dict[str, Attributes]:
        """Attribute namespaces as referenced by policies (user.*, resource.*, action.*, env.*)."""
        return {
            "user": self.user,
            "resource": self.resource,
            "action": self.action,
            "env": self.environment,
        }


@dataclass
class Decision:
    """Outcome of a PDP evaluation, including everything needed to explain it."""

    effect: str
    reason: str
    matched_rules: List[str] = field(default_factory=list)
    obligations: List[Attributes] = field(default_factory=list)
    trace: List[Attributes] = field(default_factory=list)
    policy_version: str = ""

    @property
    def allowed(self) -> bool:
        return self.effect == ALLOW
