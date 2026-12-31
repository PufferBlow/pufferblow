"""Roles and privileges. Part of ``DatabaseHandler``."""

from __future__ import annotations

import datetime
import uuid

from loguru import logger
from sqlalchemy import delete, func, select

from pufferblow.database import default_roles
from pufferblow.database.mixins.members_mixin import holds_role
from pufferblow.database.tables.privileges import Privileges
from pufferblow.database.tables.roles import Roles
from pufferblow.database.tables.users import Users
from pufferblow.services.roles.constants import DEFAULT_ROLE_ID, IMMUTABLE_ROLE_IDS


class DatabaseRolesMixin:
    """Roles and privileges."""

    def list_roles(self) -> list[Roles]:
        """Return all instance roles ordered by creation time."""
        with self.database_session() as session:
            stmt = select(Roles).order_by(Roles.created_at.asc(), Roles.role_name.asc())
            return [row[0] for row in session.execute(stmt).fetchall()]

    def get_role(self, role_id: str) -> Roles | None:
        """Return a role by id.

        Cached for ~5 minutes per role_id (same tier as `get_channel_data`).
        `UserManager.get_user_roles` calls this once per role a user holds,
        on every `user_profile()` call — message sends, profile views,
        mention notifications — even though the derived privilege set from
        the same data is already cached. Roles are few and near-static, so
        one entry per role_id serves every user holding that role.
        """
        from pufferblow.core.cache.memcache import get_cache, role_key

        cache = get_cache(self.config)
        key = role_key(str(role_id))
        cached = cache.get(key)
        if cached is not None:
            # Sentinel `False` => "we tried, the role does not exist".
            return None if cached is False else cached

        with self.database_session() as session:
            stmt = select(Roles).where(Roles.role_id == role_id)
            row = session.execute(stmt).fetchone()
            role = row[0] if row else None
            if role is not None:
                session.expunge(role)

        if cache is not None and key is not None:
            from pufferblow.core.cache.memcache import jittered_ttl

            cache.set(key, role if role is not None else False, ttl=jittered_ttl(300))

        return role

    def role_exists(self, role_id: str) -> bool:
        """Return whether a role exists."""
        return self.get_role(role_id=role_id) is not None

    def list_privileges(self) -> list[Privileges]:
        """Return all known privileges ordered by category then name."""
        with self.database_session() as session:
            stmt = select(Privileges).order_by(
                Privileges.category.asc(), Privileges.privilege_name.asc()
            )
            return [row[0] for row in session.execute(stmt).fetchall()]

    def get_privilege_ids(self) -> set[str]:
        """Return the set of valid privilege ids."""
        with self.database_session() as session:
            stmt = select(Privileges.privilege_id)
            return {row[0] for row in session.execute(stmt).fetchall()}

    def create_role(
        self,
        role_id: str,
        role_name: str,
        privileges_ids: list[str],
        badge: dict | None = None,
    ) -> Roles:
        """Create a custom role, with a badge when one is given."""
        role = Roles(
            role_id=role_id,
            role_name=role_name,
            privileges_ids=sorted(set(privileges_ids)),
            badge=badge,
        )
        with self.database_session() as session:
            session.add(role)
            session.commit()
            session.refresh(role)
            return role

    def count_badged_roles(self) -> int:
        """How many roles carry a badge of their own."""
        with self.database_session() as session:
            return sum(
                1 for row in session.execute(select(Roles)).fetchall() if row[0].badge
            )

    def update_role(
        self,
        role_id: str,
        *,
        role_name: str,
        privileges_ids: list[str],
        badge: dict | None = None,
        clear_badge: bool = False,
    ) -> Roles | None:
        """Update an existing role.

        Note: this mutates the privilege set that every user holding
        the role inherits, so the cached `pb:user_privs:{user_id}`
        values for those users become stale. We deliberately do NOT
        enumerate those users to invalidate explicitly — that would
        require a full users scan against the very table the cache
        exists to protect — and instead rely on the 60s TTL on the
        privilege cache to absorb the staleness. Role edits are an
        operator action; ~1 minute of inertia on the role change is
        acceptable.
        """
        current_timestamp = datetime.datetime.now(datetime.UTC)
        with self.database_session() as session:
            stmt = select(Roles).where(Roles.role_id == role_id)
            row = session.execute(stmt).fetchone()
            if row is None:
                return None
            role = row[0]
            role.role_name = role_name
            role.privileges_ids = sorted(set(privileges_ids))
            if clear_badge:
                role.badge = None
            elif badge is not None:
                role.badge = badge
            role.updated_at = current_timestamp
            session.add(role)
            session.commit()
            session.refresh(role)
            self._invalidate_role_cache(role_id)
            return role

    def delete_role(self, role_id: str) -> bool:
        """Delete a custom role and take it off everyone who holds it.

        Someone left with no role gets the default one. Both happen in one transaction.
        """
        holders: list[str] = []
        with self.database_session() as session:
            result = session.execute(delete(Roles).where(Roles.role_id == role_id))
            deleted = bool(result.rowcount)
            if deleted:
                for (user,) in session.execute(select(Users)).all():
                    held = list(user.roles_ids or [])
                    if role_id in held:
                        user.roles_ids = [r for r in held if r != role_id] or [
                            DEFAULT_ROLE_ID
                        ]
                        holders.append(str(user.user_id))
            session.commit()
        if deleted:
            self._invalidate_role_cache(role_id)
            for user_id in holders:
                self._invalidate_user_cache(user_id)
                self._invalidate_user_privileges_cache(user_id)
        return deleted

    def count_users_for_role(self, role_id: str) -> int:
        """Count how many users currently have a role assigned."""
        with self.database_session() as session:
            stmt = select(func.count()).select_from(Users).where(holds_role(role_id))
            return int(session.execute(stmt).scalar() or 0)

    def update_user_roles(self, user_id: str, role_ids: list[str]) -> Users | None:
        """Replace a user's assigned roles."""
        normalized_role_ids = sorted(set(role_ids or [DEFAULT_ROLE_ID]))
        current_timestamp = datetime.datetime.now(datetime.UTC)
        with self.database_session() as session:
            stmt = select(Users).where(Users.user_id == uuid.UUID(str(user_id)))
            row = session.execute(stmt).fetchone()
            if row is None:
                return None
            user = row[0]
            user.roles_ids = normalized_role_ids
            user.updated_at = current_timestamp
            session.add(user)
            session.commit()
            session.refresh(user)
            session.expunge(user)

        # Drop the user row cache so subsequent reads see the new
        # roles_ids list, and drop the resolved privilege set so the
        # next privilege check recomputes against the new roles.
        self._invalidate_user_cache(user_id)
        self._invalidate_user_privileges_cache(user_id)
        return user

    def initialize_default_roles_and_privileges(self) -> None:
        """Write the built-in roles and privileges into a database that has none."""
        with self.database_session() as session:
            if session.query(Privileges).count() or session.query(Roles).count():
                logger.info(
                    "Default roles/privileges already exist, skipping initialization"
                )
                return

            for category, privileges in default_roles.PRIVILEGES.items():
                session.add_all(
                    Privileges(
                        privilege_id=privilege_id,
                        privilege_name=name,
                        category=category,
                    )
                    for privilege_id, name in privileges.items()
                )
            session.add_all(
                Roles(role_id=role_id, role_name=name, privileges_ids=privileges)
                for role_id, (name, privileges) in default_roles.ROLES.items()
            )
            session.commit()
            logger.info("Default roles and privileges initialized successfully")

    def is_system_role(self, role_id: str) -> bool:
        """Return whether a role id is reserved by the instance."""
        return role_id in IMMUTABLE_ROLE_IDS
