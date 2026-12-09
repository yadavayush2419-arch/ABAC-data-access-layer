# ABAC Secure Data Access Layer

A multi-tenant analytics data layer where every read, export and write is authorized by attribute-based policies. Pure Python 3.9+ standard library; no installs needed.

## Run it

```
python cli.py demo                                 # 18 scenarios, writes audit.log
python cli.py matrix                               # persona x table access matrix
python cli.py query --user alice --table customers --explain
python cli.py query --user bob --table employee_salaries --network public
python cli.py audit --decision deny                # inspect the audit trail
python cli.py policies                             # list loaded rules
python -m unittest -v                              # 14 tests
```

## Architecture

| File | Role |
|---|---|
| `policies.json` | Declarative ABAC policies (data, not code) |
| `pdp.py` | Policy Decision Point: validates policies, evaluates requests, resolves obligations |
| `dal.py` | Policy Enforcement Point: asks the PDP, logs, enforces masks/filters/limits in SQL |
| `audit.py` | Append-only JSON-lines audit log + reader |
| `catalog.py` | Attribute sources: users, tables (resources), actions, environment |
| `scenarios.py` | Realistic scenarios shared by the demo and the tests |
| `cli.py` | Demo CLI / dashboard |
| `test_abac.py` | Unit tests |

## Policy model

Four attribute namespaces, referenced as `user.*`, `resource.*`, `action.*`, `env.*`:

- **user**: tenant, department, clearance, status, user_type, pii_access, export_approved, data_scope, region
- **resource**: tenant, sensitivity (0-3), departments, owner_department, shared_with, pii_columns, row_scope_column
- **action**: name, mutating, bulk
- **environment**: hour, network, mfa

A rule has an effect (`permit`/`deny`), target actions, and a list of conditions that must all hold. A condition compares an attribute with a literal (`value`) or another attribute (`ref`), e.g. `user.tenant eq resource.tenant` or `user.department in resource.departments`. No roles are hard-coded anywhere: access follows from attributes alone.

**Combining algorithm:** deny-overrides with default deny. Deny rules are checked first; otherwise at least one permit must match.

**Fail closed:** a missing attribute makes `eq/gte/in/...` false and `ne/not_in` true, so gaps in data can only cause denies. Unresolvable obligations deny the request.

**Obligations** (attached to permits, resolved by the PDP, enforced by the data layer inside the SQL):
- `mask_columns` - PII columns return `***` unless `user.pii_access` is true
- `row_filter` - region-scoped users only get rows for their own region
- `limit_rows` - e.g. partners are capped at 3 rows

## Personas

| Persona | Key attributes | Result |
|---|---|---|
| alice | acme, analytics, clearance 2, region-scoped, no PII | sales_orders (EMEA rows), customers (PII masked); nothing else |
| bob | acme, hr, clearance 3, PII access, export-approved | employee_salaries only, and only from corp/vpn with MFA |
| carol | partner-corp, partner, clearance 1 | shared sales_orders, 3 rows, business hours + MFA only |
| dave | globex tenant | own tenant's data; cross-tenant access denied |
| erin | suspended | denied everywhere (D-001) |
| grace | acme, finance, export-approved | can export sales_orders, not from a public network |

## Auditing

Every decision (allow, deny, unknown table/action) is logged as one JSON line: timestamp, request id, policy version (hash of `policies.json`), decision, reason, matched rules, full attribute snapshot for user/resource/action/environment, obligations applied, a per-rule evaluation trace, and the outcome (rows returned/written). Row values are never logged.

## Design notes

- Policies are validated at load time (unknown operator, bad effect, malformed obligation -> `PolicyError`).
- Rules are indexed per (effect, action) and evaluation short-circuits on the first failing condition and the first matching deny.
- Masking and filtering happen in the SQL (`'***' AS email`, parameterized `WHERE`), so protected data never leaves the database; table and column identifiers come only from the catalog.
- Replace `catalog.py` with an identity provider and data catalog, and swap SQLite for your warehouse, without touching the PDP.
