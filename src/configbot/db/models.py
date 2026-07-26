"""Persistent state.

Deliberately absent from every table here: rendered file content that contains
secrets. Only the *redacted* render is stored (``PlanItem.redacted_content`` /
``redacted_diff``); change detection uses ``content_sha256``, computed from the
real render but never reversible back to it. See ``configbot.render.engine``.
"""

from __future__ import annotations

import enum
from datetime import UTC, datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy import Enum as SAEnum
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(UTC)


def enum_column(enum_type: type[enum.Enum], length: int = 16) -> SAEnum:
    """Store an enum as its *value* in a VARCHAR.

    Without this, a column typed ``Mapped[SomeEnum]`` over a plain String hands
    back a bare ``str`` on read, so ``.value`` raises even though the annotation
    promises an enum. ``values_callable`` also keeps the stored text equal to the
    enum's value rather than SQLAlchemy's default of its NAME.
    """
    return SAEnum(
        enum_type,
        native_enum=False,
        length=length,
        values_callable=lambda e: [str(m.value) for m in e],
        validate_strings=True,
    )


class Base(DeclarativeBase):
    pass


class ChangeKind(enum.StrEnum):
    CREATE = "create"
    UPDATE = "update"
    NOCHANGE = "nochange"
    ORPHAN = "orphan"  # present on host, gone from repo; only removed when prune=true
    DELETE = "delete"


class PlanStatus(enum.StrEnum):
    PENDING = "pending"
    APPLYING = "applying"
    APPLIED = "applied"
    FAILED = "failed"
    SUPERSEDED = "superseded"
    ERROR = "error"  # plan itself could not be computed (bad repo, unreachable host)


class RunStatus(enum.StrEnum):
    RUNNING = "running"
    SUCCESS = "success"
    FAILED = "failed"


class LogLevel(enum.StrEnum):
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class User(Base):
    __tablename__ = "user"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ApiToken(Base):
    __tablename__ = "api_token"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    token_hash: Mapped[str] = mapped_column(Text, unique=True)
    """SHA-256 of the token. The plaintext is shown once at creation and never stored."""
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class Plan(Base):
    __tablename__ = "plan"

    id: Mapped[int] = mapped_column(primary_key=True)
    commit_sha: Mapped[str] = mapped_column(String(40), index=True)
    commit_subject: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )
    status: Mapped[PlanStatus] = mapped_column(enum_column(PlanStatus), default=PlanStatus.PENDING)
    error: Mapped[str | None] = mapped_column(Text)

    creates: Mapped[int] = mapped_column(Integer, default=0)
    updates: Mapped[int] = mapped_column(Integer, default=0)
    unchanged: Mapped[int] = mapped_column(Integer, default=0)
    orphans: Mapped[int] = mapped_column(Integer, default=0)

    items: Mapped[list[PlanItem]] = relationship(
        back_populates="plan", cascade="all, delete-orphan", order_by="PlanItem.id"
    )
    actions: Mapped[list[PlanAction]] = relationship(
        back_populates="plan", cascade="all, delete-orphan", order_by="PlanAction.id"
    )
    runs: Mapped[list[Run]] = relationship(back_populates="plan", cascade="all, delete-orphan")

    @property
    def has_changes(self) -> bool:
        return bool(self.creates or self.updates)


class PlanItem(Base):
    __tablename__ = "plan_item"

    id: Mapped[int] = mapped_column(primary_key=True)
    plan_id: Mapped[int] = mapped_column(ForeignKey("plan.id", ondelete="CASCADE"), index=True)
    host_id: Mapped[str] = mapped_column(String(128), index=True)
    bundle: Mapped[str] = mapped_column(String(128), index=True)

    source: Mapped[str] = mapped_column(Text)
    dest: Mapped[str] = mapped_column(Text)
    change: Mapped[ChangeKind] = mapped_column(enum_column(ChangeKind))

    mode: Mapped[str] = mapped_column(String(8), default="0644")
    owner: Mapped[str | None] = mapped_column(String(64))
    group: Mapped[str | None] = mapped_column(String(64))

    content_sha256: Mapped[str] = mapped_column(String(64))
    """Hash of the *real* render — safe to persist, sufficient for drift detection."""
    remote_sha256: Mapped[str | None] = mapped_column(String(64))

    contains_secrets: Mapped[bool] = mapped_column(Boolean, default=False)
    redacted_content: Mapped[str | None] = mapped_column(Text)
    redacted_diff: Mapped[str | None] = mapped_column(Text)

    plan: Mapped[Plan] = relationship(back_populates="items")

    __table_args__ = (Index("ix_plan_item_plan_host", "plan_id", "host_id"),)


class PlanAction(Base):
    __tablename__ = "plan_action"

    id: Mapped[int] = mapped_column(primary_key=True)
    plan_id: Mapped[int] = mapped_column(ForeignKey("plan.id", ondelete="CASCADE"), index=True)
    host_id: Mapped[str] = mapped_column(String(128))
    bundle: Mapped[str] = mapped_column(String(128))
    name: Mapped[str] = mapped_column(String(255))
    command: Mapped[str] = mapped_column(Text)
    will_run: Mapped[bool] = mapped_column(Boolean, default=False)
    """False when no watched file changed — shown greyed out rather than hidden."""
    timeout: Mapped[int] = mapped_column(Integer, default=300)

    plan: Mapped[Plan] = relationship(back_populates="actions")


class Run(Base):
    __tablename__ = "run"

    id: Mapped[int] = mapped_column(primary_key=True)
    plan_id: Mapped[int] = mapped_column(ForeignKey("plan.id", ondelete="CASCADE"), index=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[RunStatus] = mapped_column(enum_column(RunStatus), default=RunStatus.RUNNING)
    triggered_by: Mapped[str] = mapped_column(String(64), default="unknown")
    files_written: Mapped[int] = mapped_column(Integer, default=0)
    actions_run: Mapped[int] = mapped_column(Integer, default=0)

    plan: Mapped[Plan] = relationship(back_populates="runs")
    logs: Mapped[list[RunLog]] = relationship(
        back_populates="run", cascade="all, delete-orphan", order_by="RunLog.id"
    )


class RunLog(Base):
    __tablename__ = "run_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("run.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    level: Mapped[LogLevel] = mapped_column(enum_column(LogLevel), default=LogLevel.INFO)
    host_id: Mapped[str | None] = mapped_column(String(128))
    message: Mapped[str] = mapped_column(Text)

    run: Mapped[Run] = relationship(back_populates="logs")


class ManagedFile(Base):
    """A file configbot has actually written to a host.

    This is what makes orphan detection possible: when a file leaves the repo,
    comparing the repo's dest list against these rows is the only way to know
    that configbot — and not something else — put it there.
    """

    __tablename__ = "managed_file"

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[str] = mapped_column(String(128), index=True)
    bundle: Mapped[str] = mapped_column(String(128), index=True)
    dest: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64))
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        UniqueConstraint("host_id", "bundle", "dest", name="uq_managed_file_identity"),
    )


class HostState(Base):
    __tablename__ = "host_state"

    host_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reachable: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str | None] = mapped_column(Text)
    last_applied_sha: Mapped[str | None] = mapped_column(String(40))
    last_applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Setting(Base):
    __tablename__ = "setting"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text)

    __table_args__ = (UniqueConstraint("key"),)
