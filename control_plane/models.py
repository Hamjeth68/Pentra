"""SQLAlchemy models — the control-plane database.

This is your product's system of record. The engine writes to local run dirs;
the control plane owns tenancy, runs, findings, usage, and secrets. Nothing here
depends on pentra.

Enums mirror the architecture doc (§5). Severity/CWE/OWASP come straight from the
engine's SARIF output so the findings table matches native structure.

Domain model informed by the Find → Fix → Verify → Repeat loop: a finding is not
done when discovered — it progresses through open → triaged → fixed → verified.
The Run lifecycle similarly extends to a 'verifying' state so 1-click re-testing
of remediations is a first-class operation, not an afterthought.
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _uuid() -> str:
    return uuid.uuid4().hex


class Base(DeclarativeBase):
    pass


class Plan(str, enum.Enum):
    free = "free"
    pro = "pro"
    enterprise = "enterprise"


class Role(str, enum.Enum):
    owner = "owner"
    admin = "admin"
    member = "member"
    viewer = "viewer"


class RunStatus(str, enum.Enum):
    queued = "queued"
    provisioning = "provisioning"
    running = "running"
    finalizing = "finalizing"
    completed = "completed"
    # Find → Fix → Verify: after a fix is applied the run can re-enter
    # 'verifying' to re-test specific findings without a full rescan.
    verifying = "verifying"
    failed = "failed"
    cancelled = "cancelled"
    timed_out = "timed_out"


class Severity(str, enum.Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class FindingStatus(str, enum.Enum):
    """Lifecycle state of a single finding.

    Mirrors the Find → Fix → Verify → Repeat loop:
      open      — discovered, not yet reviewed
      triaged   — reviewed; risk accepted or assigned
      accepted  — risk accepted as-is (won't fix)
      fixed     — remediation applied by the team
      verified  — fix confirmed by a re-test (Verify step)
      regressed — previously verified finding re-appeared
    """
    open = "open"
    triaged = "triaged"
    accepted = "accepted"
    fixed = "fixed"
    verified = "verified"
    regressed = "regressed"


class EngagementType(str, enum.Enum):
    """High-level engagement category that drives scan scope and reporting.

    standard          — general-purpose autonomous pentest (OWASP Top 10 + beyond)
    continuous        — scheduled/recurring validation; tracks drift over time (RBVM)
    ad_password_audit — Active Directory credential testing: spray, stuffing, reuse,
                        cracking; maps credential blast radius across the environment
    phishing_impact   — simulates a successful phish; measures lateral movement and
                        data access achievable with harvested credentials
    network_seg       — validates network segmentation controls between zones
    insider_threat    — tests what a credentialed internal user can reach/exfiltrate
    """
    standard = "standard"
    continuous = "continuous"
    ad_password_audit = "ad_password_audit"
    phishing_impact = "phishing_impact"
    network_seg = "network_seg"
    insider_threat = "insider_threat"


class AssetType(str, enum.Enum):
    """The type of a registered target asset."""
    web_app = "web_app"
    api = "api"
    network = "network"          # IP range / subnet
    ad_environment = "ad_environment"  # Active Directory domain
    endpoint = "endpoint"        # individual host / workstation
    cloud_account = "cloud_account"
    repo = "repo"


class Org(Base):
    __tablename__ = "orgs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200))
    plan: Mapped[Plan] = mapped_column(Enum(Plan), default=Plan.free)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    users: Mapped[list["User"]] = relationship(back_populates="org")
    runs: Mapped[list["Run"]] = relationship(back_populates="org")
    llm_config: Mapped["LlmConfig | None"] = relationship(back_populates="org", uselist=False, cascade="all, delete-orphan")


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"))
    email: Mapped[str] = mapped_column(String(320), unique=True)
    role: Mapped[Role] = mapped_column(Enum(Role), default=Role.member)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    org: Mapped[Org] = relationship(back_populates="users")


class Membership(Base):
    """A dashboard identity's role in one org.

    ``subject`` is the identity provider's stable user id (Clerk ``sub``,
    e.g. ``user_2abc``). One subject may belong to many orgs with a different
    role in each; this table, not the token, is the source of truth for
    authorization.
    """
    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("org_id", "subject", name="uq_membership_org_subject"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id", ondelete="CASCADE"), index=True)
    subject: Mapped[str] = mapped_column(String(255), index=True)
    role: Mapped[Role] = mapped_column(Enum(Role), default=Role.member)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"))
    hash: Mapped[str] = mapped_column(String(128))          # store only the hash
    scopes: Mapped[dict] = mapped_column(JSON, default=dict)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Target(Base):
    """A registered, owned asset.

    verified_at must be set before a run can target this asset in production.
    scope_json carries the sandbox egress allowlist derived from the verified scope.
    asset_type drives how the engine classifies and approaches the target.
    """
    __tablename__ = "targets"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"))
    kind: Mapped[str] = mapped_column(String(32))            # repo | domain | api_spec | network | ad
    asset_type: Mapped[str | None] = mapped_column(
        Enum(AssetType, name="asset_type_enum", create_constraint=True),
        nullable=True,
    )
    value: Mapped[str] = mapped_column(Text)
    scope_json: Mapped[dict] = mapped_column(JSON, default=dict)   # egress allowlist
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Run(Base):
    """One execution of the scan engine against one or more targets.

    engagement_type drives the scan persona and report template.
    verify_of_run_id links a verification re-run to the original run whose
    findings it is re-testing (Find → Fix → Verify loop).
    """
    __tablename__ = "runs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"))
    target_id: Mapped[str | None] = mapped_column(ForeignKey("targets.id"), nullable=True)
    status: Mapped[RunStatus] = mapped_column(Enum(RunStatus), default=RunStatus.queued)
    scan_mode: Mapped[str] = mapped_column(String(32), default="deep")
    engagement_type: Mapped[str] = mapped_column(
        Enum(EngagementType, name="engagement_type_enum", create_constraint=True),
        default=EngagementType.standard,
        server_default=EngagementType.standard.value,
    )
    # If set, this run is a verification re-run of a prior run's fixed findings.
    verify_of_run_id: Mapped[str | None] = mapped_column(
        ForeignKey("runs.id"), nullable=True
    )
    backend: Mapped[str] = mapped_column(String(64), default="docker")
    engine_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    instruction: Mapped[str] = mapped_column(Text, default="")
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    tokens_in: Mapped[int] = mapped_column(BigInteger, default=0)
    tokens_out: Mapped[int] = mapped_column(BigInteger, default=0)
    cost_cents: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    org: Mapped[Org] = relationship(back_populates="runs")
    findings: Mapped[list["Finding"]] = relationship(back_populates="run", foreign_keys="Finding.run_id")


class Finding(Base):
    """A validated vulnerability finding.

    Lifecycle: open → triaged → fixed → verified (FindingStatus).

    attack_path_json stores the ordered chain of steps the agent used to reach
    this finding (host → service → auth bypass → data access), enabling attack
    path visualization like NodeZero's graph view.

    blast_radius_json captures what an attacker could reach FROM this finding:
    downstream services, credentials, data stores — the 'so what' beyond CVSS.

    fix_action is a machine-readable 1-click remediation hint (e.g. patch version,
    config change, firewall rule) that can be rendered as an actionable fix card.

    fix_verified_at is set when a verification re-run confirms the fix closed the
    finding. Regression detection: if a verified finding reappears in a later run,
    its status flips to 'regressed'.
    """
    __tablename__ = "findings"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"))
    severity: Mapped[Severity] = mapped_column(Enum(Severity), default=Severity.info)
    status: Mapped[FindingStatus] = mapped_column(
        Enum(FindingStatus, name="finding_status_enum", create_constraint=True),
        default=FindingStatus.open,
        server_default=FindingStatus.open.value,
    )
    cwe: Mapped[str | None] = mapped_column(String(32), nullable=True)
    owasp: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    title: Mapped[str] = mapped_column(Text)
    poc_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    dedupe_key: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # Attack path chain: list of {"step": int, "host": str, "action": str, "result": str}
    attack_path_json: Mapped[list | None] = mapped_column(JSON, nullable=True)

    # Blast radius: {"reachable_hosts": [...], "exposed_credentials": int,
    #                "exposed_data_stores": [...], "lateral_movement_paths": int}
    blast_radius_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    # 1-click fix hint: {"type": "patch|config|firewall|rotate_cred",
    #                    "description": str, "references": [...]}
    fix_action: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    # Set when a verification run confirms this finding is closed.
    fix_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    fix_verified_by_run_id: Mapped[str | None] = mapped_column(
        ForeignKey("runs.id"), nullable=True
    )

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    run: Mapped[Run] = relationship(back_populates="findings", foreign_keys=[run_id])


class Artifact(Base):
    __tablename__ = "artifacts"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"))
    kind: Mapped[str] = mapped_column(String(32))            # sarif | log | report_pdf | report_md
    object_key: Mapped[str] = mapped_column(Text)           # S3/GCS key or local path
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class UsageEvent(Base):
    __tablename__ = "usage_events"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"))
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"))
    tokens: Mapped[int] = mapped_column(BigInteger, default=0)
    cost_cents: Mapped[int] = mapped_column(Integer, default=0)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Secret(Base):
    __tablename__ = "secrets"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id"))
    kind: Mapped[str] = mapped_column(String(32))            # llm_key | target_cred
    ciphertext: Mapped[str] = mapped_column(Text)          # KMS-encrypted; never plaintext
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── LLM Configuration ─────────────────────────────────────────────────────────

class LlmProvider(str, enum.Enum):
    openrouter = "openrouter"   # BYOK via OpenRouter aggregator
    anthropic  = "anthropic"    # Direct Anthropic key
    openai     = "openai"       # Direct OpenAI key
    google     = "google"       # Direct Google AI (Gemini) key — generous free tier
    groq       = "groq"         # Direct Groq key — fast, free tier
    platform   = "platform"     # Pentra platform free-tier (no key stored)
    ollama     = "ollama"       # Self-hosted model on the operator's machine (no key);
                                # only allowed when PENTRA_LOCAL_MODELS=1


class LlmConfig(Base):
    """Per-org LLM provider + model selection.

    One row per org. key_secret_id → secrets.id when a BYOK key is stored;
    NULL when using the platform free tier.
    model_id is a LiteLLM-format string e.g. 'openrouter/z-ai/glm-5.3'.
    """
    __tablename__ = "llm_configs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    org_id: Mapped[str] = mapped_column(ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    provider: Mapped[str] = mapped_column(
        Enum(LlmProvider, name="llm_provider_enum", create_constraint=True),
        nullable=False,
        default=LlmProvider.platform,
        server_default=LlmProvider.platform.value,
    )
    model_id: Mapped[str] = mapped_column(
        String(256),
        nullable=False,
        default="openrouter/z-ai/glm-5.3",
        server_default="openrouter/z-ai/glm-5.3",
    )
    key_secret_id: Mapped[str | None] = mapped_column(
        ForeignKey("secrets.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    org: Mapped[Org] = relationship(back_populates="llm_config")
    key_secret: Mapped[Secret | None] = relationship()
