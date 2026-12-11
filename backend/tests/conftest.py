import os
import subprocess
import sys
from pathlib import Path

os.environ.setdefault("DATABASE_URL", "postgresql://copilot:copilot@localhost:5432/copilot")
os.environ.setdefault("SQL_ROLE_PII", "copilot_ro_pii")
os.environ.setdefault("SQL_ROLE_NOPII", "copilot_ro_nopii")
os.environ.setdefault("ENV", "dev")
os.environ.setdefault("CHAT_RATE_PER_MIN", "100")
os.environ.setdefault("LOGIN_RATE_PER_MIN", "100")

import psycopg
import pytest

BACKEND = Path(__file__).resolve().parents[1]


def _db_up() -> bool:
    try:
        with psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=3):
            return True
    except Exception:
        return False


@pytest.fixture(scope="session")
def db_ready():
    if not _db_up():
        pytest.skip("Postgres not reachable (set DATABASE_URL)")
    subprocess.run([sys.executable, "-m", "scripts.seed", "--reset"], cwd=BACKEND, check=True, capture_output=True)
    return True
