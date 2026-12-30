"""Privileges that nothing ever checked are taken out of the catalog, and two grants are put right.

Ticking one of ``RETIRED`` never did anything. Their presence in the catalog is also what says a database has not been
through this yet, so everything here happens once and later choices by the owner are left alone:

* the retired ids leave the catalog and every role;
* ``manage_server_privileges`` leaves every role but the owner's. It did nothing when it was ticked and now lets its
  holder manage roles, so nobody should get that power without the owner choosing it again;
* ``view_files`` leaves the built-in user and moderator roles. It opens the list of every stored file.

Used at boot and by Alembic revision 0017.
"""

from __future__ import annotations

import json

import sqlalchemy as sa

RETIRED = (
    "create_users",
    "delete_users",
    "edit_users",
    "view_users",
    "reset_user_tokens",
    "edit_messages",
    "view_messages",
)


def _kept(role_id: str, privileges: list[str]) -> list[str]:
    dropped = set(RETIRED)
    if role_id != "owner":
        dropped.add("manage_server_privileges")
    if role_id in ("user", "moderator"):
        dropped.add("view_files")
    return [privilege for privilege in privileges if privilege not in dropped]


def apply(bind) -> None:
    tables = set(sa.inspect(bind).get_table_names())
    if not {"privileges", "roles"} <= tables:
        return
    catalog = {
        row[0] for row in bind.execute(sa.text("SELECT privilege_id FROM privileges"))
    }
    if not catalog & set(RETIRED):
        return

    postgres = bind.dialect.name == "postgresql"
    for role_id, current in bind.execute(
        sa.text("SELECT role_id, privileges_ids FROM roles")
    ).all():
        if isinstance(current, str):
            current = json.loads(current or "[]")
        current = list(current or [])
        kept = _kept(role_id, current)
        if kept != current:
            bind.execute(
                sa.text("UPDATE roles SET privileges_ids = :ids WHERE role_id = :id"),
                {"ids": kept if postgres else json.dumps(kept), "id": role_id},
            )

    for privilege_id in RETIRED:
        bind.execute(
            sa.text("DELETE FROM privileges WHERE privilege_id = :id"),
            {"id": privilege_id},
        )
