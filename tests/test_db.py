from __future__ import annotations

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from configbot.db.models import ChangeKind, Plan, PlanItem, PlanStatus
from configbot.db.session import Database


async def test_schema_creates_and_pragmas_applied(db: Database) -> None:
    async with db.session() as session:
        mode = await session.scalar(text("PRAGMA journal_mode"))
        fks = await session.scalar(text("PRAGMA foreign_keys"))

    assert str(mode).lower() == "wal"
    assert fks == 1


async def test_plan_items_cascade_on_plan_delete(db: Database) -> None:
    async with db.session() as session:
        plan = Plan(commit_sha="a" * 40, commit_subject="add jellyfin", status=PlanStatus.PENDING)
        plan.items.append(
            PlanItem(
                host_id="dockerhost1",
                bundle="jellyfin",
                source="docker-compose.yml.j2",
                dest="/opt/stacks/jellyfin/docker-compose.yml",
                change=ChangeKind.CREATE,
                content_sha256="b" * 64,
            )
        )
        session.add(plan)

    async with db.session() as session:
        plan = (await session.scalars(select(Plan))).one()
        await session.delete(plan)

    async with db.session() as session:
        assert (await session.scalars(select(PlanItem))).all() == []


async def test_api_token_hash_is_unique(db: Database) -> None:
    from configbot.db.models import ApiToken

    async with db.session() as session:
        session.add(ApiToken(name="ci", token_hash="c" * 64))

    with pytest.raises(IntegrityError):
        async with db.session() as session:
            session.add(ApiToken(name="other", token_hash="c" * 64))
