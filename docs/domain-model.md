# Agentic Pentesting Platform — Domain Model

> Reference for engineers, product, and the AI scan engine. Describes the
> conceptual model, engagement types, the Find → Fix → Verify loop, and
> how they map to the data model and API.

---

## Core Loop: Find → Fix → Verify → Repeat

Every engagement follows this loop:

```
┌─────────┐     ┌─────────┐     ┌──────────┐     ┌─────────┐
│  FIND   │────▶│   FIX   │────▶│  VERIFY  │────▶│ REPEAT  │
│ (scan)  │     │(remediate│     │ (re-test)│     │(schedule│
│         │     │  + triage│     │          │     │ /drift) │
└─────────┘     └─────────┘     └──────────┘     └─────────┘
```

- **Find**: an autonomous scan engine runs against the target, exploits vulnerabilities, chains findings into attack paths, and returns only validated findings with proof-of-concept evidence.
- **Fix**: the security team (or 1-click automation) applies remediations. Each finding carries a `fix_action` hint — a specific, actionable step (patch version, config change, firewall rule, credential rotation).
- **Verify**: a targeted re-run re-tests only the fixed findings. If the exploit no longer works → `verified`. If it still works → `regressed`.
- **Repeat**: continuous scheduled scans detect drift — new exposures introduced by deployments, configuration changes, or new attack techniques.

---

## Engagement Types

Each engagement type has a distinct reconnaissance focus, agent persona, and report template.

| Type | Description | Primary Focus |
|---|---|---|
| `standard` | General autonomous pentest | OWASP Top 10 + beyond; full attack path chaining |
| `continuous` | Scheduled validation / RBVM | Drift detection, regression tracking, MTTR measurement |
| `ad_password_audit` | Active Directory credential audit | Spray, stuffing, reuse, cracking; credential blast radius |
| `phishing_impact` | Post-phish lateral movement | Blast radius from a compromised credential |
| `network_seg` | Network segmentation validation | Boundary traversal; zone-pair scorecard |
| `insider_threat` | Credentialed insider simulation | Data access, exfiltration paths, privilege escalation |

### AD Password Audit
Tests four credential attack vectors against Active Directory:
1. **Password spraying** — small password set across many accounts (avoids lockout)
2. **Credential stuffing** — known-breached pairs tested against AD + downstream services
3. **Password reuse** — local admin / service account creds tested laterally
4. **Password cracking** — offline cracking of obtainable NTLM hashes

Output is a **credential blast radius map**: for each compromised account, what systems and data are reachable? This frames remediation as organizational risk, not individual account hygiene.

### Phishing Impact Test
Assumes a successful phish has already occurred. Measures:
- What can the phished user's credential access directly?
- How far can an attacker pivot from that initial foothold?
- Do MFA, conditional access, or network controls limit the damage?

Output answers: *"A single phished credential at role X exposes Y systems and Z data stores."*

### Continuous / RBVM
Runs on a schedule (daily / weekly / per-deployment). Tracks:
- **New findings**: regressions or newly introduced exposures
- **Closed findings**: confirms fixes held across deployments
- **MTTR** (Mean Time to Remediate): time from `finding.created_at` to `finding.fix_verified_at`
- **MTTM** (Mean Time to Mobilize): time from finding discovery to triage assignment

---

## Finding Lifecycle

```
open ──▶ triaged ──▶ fixed ──▶ verified
  │                              │
  └──▶ accepted (risk accepted)  └──▶ regressed (fix didn't hold)
```

Each finding carries:
- **`attack_path_json`**: ordered chain of steps (host → service → auth bypass → data access). Enables attack path graph visualization.
- **`blast_radius_json`**: what an attacker can reach *from* this foothold — downstream hosts, credentials, data stores, lateral movement paths.
- **`fix_action`**: machine-readable remediation hint. Types: `patch`, `config`, `firewall`, `rotate_cred`. Rendered as a 1-click fix card in the UI.
- **`cvss_score`**: numeric severity for RBVM prioritization alongside categorical severity.
- **`fix_verified_at`**: set by a successful Verify run; drives MTTR calculation.

---

## Scan Modes

| Mode | Time | Use case |
|---|---|---|
| `quick` | Minutes | Triage, CI gate, verification re-runs |
| `standard` | ~30 min | Dev/staging validation, feature branch scans |
| `deep` | Hours | Pre-release audit, full engagement, RBVM baseline |

Verification re-runs always use `quick` — they are scoped to re-testing known findings.

---

## Scan Engine Operations (Advanced)

These are persona-level operations the instruction context enables. They are not separate scan modes — they drive what the agent focuses on within a standard deep scan.

| Op | What it does |
|---|---|
| **HVT** (High-Value Targeting) | Prioritises attack paths leading to the most sensitive assets (crown jewels). Useful when the environment is large and the team wants the highest-impact findings first. |
| **ADP** (Advanced Data Pilfering) | After initial access, focuses on enumerating and exfiltrating representative samples from data stores — demonstrates real data exposure. |
| **Attack Path Chaining** | Default for all scans. Every finding shows the full chain from initial access to the validated impact. |
| **Proof of Exploitation** | Every finding requires a working exploit or unambiguous evidence — no theoretical findings. |

---

## API: Find → Fix → Verify Endpoints

```
POST   /v1/runs                           Launch a scan (Find)
GET    /v1/runs/{id}                      Run status + metadata
GET    /v1/runs/{id}/findings             Validated findings
PATCH  /v1/runs/{id}/findings/{fid}       Triage / mark fixed (Fix)
POST   /v1/runs/{id}/verify               Launch verification re-run (Verify)
POST   /v1/runs/{id}/cancel               Cancel a running scan
```

### RunCreate request body

```json
{
  "targets": ["https://staging.example.com"],
  "scan_mode": "standard",
  "engagement_type": "standard",
  "instruction": "Focus on auth bypass and IDOR. Credentials: user@example.com:pass123",
  "max_budget_usd": 10.0
}
```

### Marking a finding fixed (PATCH)

```json
{
  "status": "fixed",
  "fix_action": {
    "type": "patch",
    "description": "Upgrade express to >=4.19.0 (CVE-2024-29041)",
    "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-29041"]
  }
}
```

### Launching a verification re-run (POST /verify)

```json
{
  "finding_ids": ["abc123", "def456"],
  "max_budget_usd": 2.0
}
```

If `finding_ids` is empty, all findings with `status=fixed` in the original run are re-tested.

---

## Reporting

Each completed scan produces:

| Artifact | Contents |
|---|---|
| `penetration_test_report.md` | Executive summary — findings by severity, attack paths, blast radius, MTTR |
| `vulnerabilities/*.md` | One file per finding — PoC, fix action, attack path, blast radius |
| `vulnerabilities.json` | Structured findings for ASPM/SIEM ingestion |
| `findings.sarif` | SARIF 2.1.0 for GitHub code scanning |
| `run.json` | Run metadata, status, targets, usage, cost |

Report tone adapts to engagement type: an AD audit report leads with credential blast radius and lockout risk; a phishing impact test leads with data exposure and lateral movement.

---

## Multi-Tenancy (MSSP / Enterprise)

The platform is built for multi-tenant operation:
- Each `Org` has its own `LlmConfig` (BYOK model + key), findings, runs, and usage events
- `Role` controls which users can launch scans vs. view-only
- `Target.verified_at` is the ownership gate — no external scan without domain verification
- Usage is tracked per-org via `UsageEvent` for billing and RBVM metrics (MTTR, MTTM, scan frequency)

For MSSP personas: one operator org manages multiple client orgs. Each client has its own isolated data; the operator can view across clients (requires a role check at the API layer — stub is in `runs.py:current_org`).

---

## Metrics (RBVM)

| Metric | Definition | Source |
|---|---|---|
| MTTR | Time from `finding.created_at` to `finding.fix_verified_at` | `findings` table |
| MTTM | Time from `finding.created_at` to first status change away from `open` | `findings` table (needs audit log) |
| Scan frequency | Count of `completed` runs per org per period | `runs` table |
| Verification rate | % of `fixed` findings that reach `verified` status | `findings` table |
| Regression rate | % of `verified` findings that return to `regressed` | `findings` table |
| Blast radius coverage | % of findings with `blast_radius_json` populated | `findings` table |
