"""Shared test fixtures.

The database lives under data/ on purpose: SQLite cannot create a file inside a
freshly made temporary subdirectory in this environment, while a direct path in
the project (or the temp root) works.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import load_config
from app.db import init_db, make_engine, make_session_factory
from app.main import create_app
from app.models import User
from app.security import hash_password
from app.services.reputation import ensure_reputation_seeded

PASSWORD = "correct-horse-battery-42"


@pytest.fixture()
def settings():
    base = load_config()
    tag = uuid.uuid4().hex[:10]
    db_path = Path(f"data/test-{tag}.db")
    reports = Path(f"data/.test-reports-{tag}")
    base.config.database.url = f"sqlite:///{db_path}"
    base.config.reports.dir = str(reports)
    base.config.ingest.auto_triage = False
    base.config.app.secure_cookies = False
    created = [db_path, Path(str(db_path) + "-wal"), Path(str(db_path) + "-shm")]
    yield base
    for path in created:
        path.unlink(missing_ok=True)
    if reports.exists():
        for child in reports.iterdir():
            child.unlink(missing_ok=True)
        reports.rmdir()


@pytest.fixture()
def factory(settings):
    engine = make_engine(settings.config.database.url)
    init_db(engine)
    session_factory = make_session_factory(engine)
    with session_factory() as db:
        ensure_reputation_seeded(db, settings.root / "data" / "ip_reputation.csv")
        db.commit()
    try:
        yield session_factory
    finally:
        engine.dispose()


@pytest.fixture()
def admin(factory):
    with factory() as db:
        user = User(
            username="analyst",
            display_name="Test Analyst",
            role="admin",
            password_hash=hash_password(PASSWORD),
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        db.expunge(user)
    return user


@pytest.fixture()
def client(settings, factory, admin):
    app = create_app(settings)
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.state.engine.dispose()


def csrf_from(html: str) -> str:
    marker = 'name="csrf_token" value="'
    start = html.find(marker)
    assert start != -1, "page has no CSRF token"
    start += len(marker)
    end = html.find('"', start)
    return html[start:end]


@pytest.fixture()
def logged_in(client):
    page = client.get("/login")
    assert page.status_code == 200
    token = csrf_from(page.text)
    response = client.post(
        "/login",
        data={"username": "analyst", "password": PASSWORD, "csrf_token": token},
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text
    return client
