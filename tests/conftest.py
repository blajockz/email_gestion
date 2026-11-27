from pathlib import Path
from typing import Any

import pytest

from app import create_app
from automation import AutomationStore
from security_vault import EnvVault


@pytest.fixture
def env_path(tmp_path: Path) -> Path:
    return tmp_path / ".env"


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "test_automation.db"


@pytest.fixture
def vault(env_path: Path) -> EnvVault:
    return EnvVault(env_path=env_path)


@pytest.fixture
def store(db_path: Path) -> AutomationStore:
    return AutomationStore(db_path=db_path)


@pytest.fixture
def flask_app(env_path: Path, db_path: Path) -> Any:
    app = create_app(env_path=env_path, db_path=db_path, start_scheduler=False)
    app.config["TESTING"] = True
    return app


@pytest.fixture
def client(flask_app: Any) -> Any:
    return flask_app.test_client()


@pytest.fixture
def auth_client(client: Any) -> tuple[Any, dict[str, str]]:
    resp = client.post(
        "/api/auth/setup",
        json={
            "passphrase": "StrongPassword!2026",
            "confirm_passphrase": "StrongPassword!2026",
            "smtp": {
                "host": "smtp.example.com",
                "port": 587,
                "user": "sender@example.com",
                "app_password": "secret-app-password-1234",
                "sender_name": "AYBMail",
                "security_mode": "STARTTLS",
                "dry_run": True,
            },
        },
    )
    assert resp.status_code == 201
    csrf = resp.get_json()["csrf_token"]
    return client, {"X-CSRF-Token": csrf}
