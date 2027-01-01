import pytest
from pydantic import ValidationError

from app.config import Settings
from app.security.sql_guard import validate_and_rewrite


@pytest.mark.parametrize("limit", [0, -1])
def test_invalid_row_limit_at_startup(limit):
    with pytest.raises(ValidationError, match="mcp_max_rows"):
        Settings(mcp_max_rows=limit)


@pytest.mark.parametrize("limit", [0, -1])
def test_invalid_row_limit_in_direct_calls(limit):
    with pytest.raises(ValueError, match="max_rows"):
        validate_and_rewrite("SELECT 1", allowed_tables=set(), pii_allowed=False, max_rows=limit)
