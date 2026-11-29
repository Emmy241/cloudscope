"""ORM models. Imported by migrations/env.py so every table registers on Base.metadata.

M0 has no domain tables; workspaces, users and the audit trail arrive in M1.
"""

from __future__ import annotations

from app.db import Base

__all__ = ["Base"]
