"""The UUID column type the tables use."""

from __future__ import annotations

from sqlalchemy.dialects.postgresql import UUID as SA_UUID

__all__ = ["SA_UUID"]
