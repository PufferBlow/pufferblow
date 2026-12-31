import base64
import datetime
import hashlib
import hmac
import random
import string
import uuid

from loguru import logger

# Models
from pufferblow.core.config.config_model import Config, instance_id_of
from pufferblow.core.errors import ApiError, ErrorCode

# Log messages
from pufferblow.core.logger.msgs import debug, info

# Encrypt manager
from pufferblow.core.security.encrypt import Encrypt
from pufferblow.core.security.password_digest import hash_password, verify_password

# Database handler
from pufferblow.database.database_handler import DatabaseHandler

# Tables dataclass
from pufferblow.database.tables.users import Users
from pufferblow.services.appearance.appearance import derive_accent_color
from pufferblow.services.appearance.default_art import (
    default_avatar_url,
    default_banner_url,
)
from pufferblow.services.appearance.role_badges import effective_badge

# AuthToken manager
from pufferblow.services.auth.auth_token_manager import AuthTokenManager
from pufferblow.services.roles.constants import DEFAULT_ROLE_ID, OWNER_ROLE_ID
from pufferblow.services.users.status import normalize_user_status

#: The name an erased account is left under. Nobody can sign up with it, so nobody can pose as a deleted person.
DELETED_PREFIX = "deleted_"


# ── LQIP URL resolution ───────────────────────────────────────────────
# Stored avatar / banner URLs look like `/storage/{file_hash}` (see
# `storage_manager.upload_file`). To check whether a low-quality
# placeholder exists for one of them we extract the hash, look up
# `FileObjects.lqip_path`, and only emit a `?variant=lqip` URL when
# the placeholder was actually generated and stored. Returning None
# for "no LQIP" is intentional — the client treats a missing field
# as "skeleton until full image loads".
def _resolve_storage_lqip_url(
    storage_url: str | None, database_handler: DatabaseHandler
) -> str | None:
    if not storage_url:
        return None
    # Only `/storage/{hash}`-form URLs can have an LQIP. External
    # avatars (e.g. dicebear identicons baked into avatar_url) just
    # pass through with no LQIP.
    marker = "/storage/"
    idx = storage_url.find(marker)
    if idx == -1:
        return None
    # Hash is everything after `/storage/` up to a `?` or `#` if present.
    tail = storage_url[idx + len(marker) :]
    for terminator in ("?", "#"):
        cut = tail.find(terminator)
        if cut != -1:
            tail = tail[:cut]
    file_hash = tail.strip("/").strip()
    if not file_hash or len(file_hash) != 64:
        return None
    try:
        file_obj = database_handler.get_file_object_by_hash(file_hash)
    except Exception:
        return None
    if not file_obj or not getattr(file_obj, "lqip_path", None):
        return None
    # Keep the same base URL the client built `storage_url` from so
    # we don't accidentally cross instance boundaries — just append
    # the variant query string. Strip an existing query if there is
    # one (won't happen with the current write path, but defensive).
    base = storage_url.split("?", 1)[0]
    return f"{base}?variant=lqip"


def _utc(value: datetime.datetime | None) -> datetime.datetime | None:
    """Times are stored in UTC, some of them without saying so."""
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=datetime.UTC)


def moderation_state(restriction) -> dict:
    """A ``MemberRestrictions`` row (or none) as the API gives it. A timeout that has run out is not one."""
    banned_at = _utc(restriction.banned_at) if restriction else None
    until = _utc(restriction.timeout_until) if restriction else None
    if until is not None and until <= datetime.datetime.now(datetime.UTC):
        until = None
    return {
        "is_banned": banned_at is not None,
        "ban_reason": restriction.ban_reason if banned_at else None,
        "banned_at": banned_at.isoformat() if banned_at else None,
        "timeout_until": until.isoformat() if until else None,
        "timeout_reason": restriction.timeout_reason if until else None,
        "is_timed_out": until is not None,
    }


class UserManager:
    """User manager class"""

    def __init__(
        self,
        database_handler: DatabaseHandler,
        auth_token_manager: AuthTokenManager,
        encrypt_manager: Encrypt,
        config: Config,
    ) -> None:
        """Initialize the instance."""
        self.database_handler = database_handler
        self.auth_token_manager = auth_token_manager
        self.encrypt_manager = encrypt_manager
        self.config = config

    def sign_up(
        self,
        username: str,
        password: str,
        is_moderator: bool | None = False,
        is_owner: bool | None = False,
        membership_status: str = "active",
    ) -> Users:
        """Sign up a new user with provided credentials.

        Creates a new user account by hashing the password, generating
        authentication tokens, and setting up default user properties.

        Args:
            username (str): Unique username for the user account.
            password (str): Plain text password (will be encrypted).
            is_moderator (bool, optional): Make them a moderator. Defaults to False.
            is_owner (bool, optional): Set server owner privileges. Defaults to False.

        Returns:
            Users: A new Users table instance with populated fields.

        Raises:
            ValueError: If username is already taken or invalid.

        Example:
            >>> manager = UserManager(...)
            >>> user = manager.sign_up("john_doe", "password123")
            >>> print(user.username)
            'john_doe'
            >>> print(user.status)
            'online'
        """
        from pufferblow.services.notifications.notifications_manager import (
            is_reserved_username,
        )

        if is_reserved_username(username):
            raise ValueError(f"The username '{username}' is reserved.")

        new_user = Users()

        user_id = self._generate_user_id(username=username)
        # Persist a non-session bootstrap token in DB; active sessions use JWT access/refresh tokens.
        auth_token = f"bootstrap.{uuid.uuid4().hex}{uuid.uuid4().hex}"
        auth_token_expire_time = datetime.datetime.now(
            datetime.UTC
        ) + datetime.timedelta(days=30)

        new_user.user_id = uuid.UUID(user_id)  # Convert string UUID to UUID object
        new_user.username = username
        new_user.password = (
            password  # Pass plain password to be encrypted in DB handler
        )
        new_user.raw_auth_token = auth_token
        new_user.auth_token = (
            auth_token  # Pass plain token to be encrypted in DB handler
        )
        new_user.origin_server = instance_id_of(self.config)
        new_user.auth_token_expire_time = auth_token_expire_time
        new_user.status = "online"
        new_user.membership_status = membership_status

        # Appearance defaults. avatar_kind / banner_kind default at the
        # column level too, but setting them here makes the intent
        # explicit and survives ORM session flush ordering quirks.
        # accent_color is derived from user_id (stable per user, varies
        # across users on the same instance). avatar_seed defaults to
        # the user_id so the identicon is stable until the user clicks
        # "shuffle" in the appearance settings.
        # The default art is a real file the server hosts; the URL goes in avatar_url / banner_url so
        # every client shows the same picture, official or not.
        new_user.avatar_kind = "identicon"
        new_user.banner_kind = "default"
        new_user.accent_color = derive_accent_color(user_id)
        new_user.avatar_seed = user_id
        new_user.avatar_url = default_avatar_url(user_id)
        new_user.banner_url = default_banner_url(user_id)
        new_user.joined_servers_ids = [
            self.database_handler.get_server_id(),
        ]

        # Set user roles based on parameters
        if is_owner:
            new_user.roles_ids = [OWNER_ROLE_ID]
        elif is_moderator:
            new_user.roles_ids = ["moderator"]
        else:
            new_user.roles_ids = [DEFAULT_ROLE_ID]

        # Use datetime objects with UTC timezone for database compatibility
        new_user.created_at = datetime.datetime.now(datetime.UTC)
        new_user.last_seen = datetime.datetime.now(datetime.UTC)

        self.database_handler.sign_up(user_data=new_user)

        return new_user

    def sign_in(
        self, username: str, password: str
    ) -> tuple[Users | None, bool, str | None]:
        """
        Sign in a user

        Args:
            username (str): The account's username.
            password (str): The account's password.

        Returns:
            tuple: (user, success, failure_reason)
        """
        user = self.database_handler.get_user(username=username)

        user.auth_token = self._decrypt_data(
            user_id=user.user_id, data=user.auth_token, associated_to="auth_token"
        )

        current_instance = instance_id_of(self.config)
        if str(user.origin_server) != current_instance:
            return (None, False, "instance_mismatch")

        if self.is_banned(str(user.user_id)):
            return (None, False, "banned")

        if self._password_matches(
            user_id=user.user_id, stored=user.password, given=password
        ):
            # Only said once the password is right, so this cannot be used to find out who has an account.
            status = getattr(user, "membership_status", "active") or "active"
            if status == "pending":
                return (None, False, "membership_pending")
            if status == "denied":
                return (None, False, "membership_denied")
            if status == "kicked":
                return (None, False, "membership_removed")
            return (user, True, None)

        return (None, False, "invalid_password")

    def _password_matches(self, user_id, stored: str, given: str) -> bool:
        """Whether ``given`` is the password ``stored`` was made from.

        On Postgres the stored value is encrypted and is decrypted to compare. The SQLite test database
        has no keys, so it keeps a salted scrypt digest instead (see ``DatabaseHandler.sign_up`` and
        ``security/password_digest.py``) and the comparison is made against that.
        """
        if self._is_sqlite():
            return verify_password(stored, given)
        decrypted = self._decrypt_data(
            user_id=user_id, data=stored, associated_to="password"
        )
        return hmac.compare_digest(decrypted.encode(), given.encode())

    def _is_sqlite(self) -> bool:
        return str(self.database_handler.database_engine.url).startswith("sqlite://")

    @staticmethod
    def _normalize_target_domain(target: str) -> str:
        """Strip scheme + trailing slash so server_id stays canonical.

        The federation primitive is `host:port` (since the v1.0
        rewrite). Users typing `https://chat.example/` should land
        the same row as users typing `chat.example`.
        """
        cleaned = target.strip().rstrip("/")
        for prefix in ("https://", "http://"):
            if cleaned.startswith(prefix):
                cleaned = cleaned[len(prefix) :]
                break
        return cleaned

    def join_server(
        self, user_id: str, target: str
    ) -> tuple[bool, str | None, dict | None]:
        """Add a remote instance to the user's joined-servers list.

        Validation runs in three layers:

        1. Normalize the target to canonical `host:port` form so the
           same physical instance reached by two URL spellings
           dedupes.
        2. Verify the target is actually a Pufferblow instance by
           hitting `/api/v1/system/server-info`. The response shape
           is enough to surface a server name + avatar to the
           client without a second round trip. If the target is
           unreachable or returns garbage, the join is refused.
        3. Persist to `Users.joined_servers_ids` via the database
           handler. Idempotent.

        Returns `(ok, error_code, server_info)`. Error codes are
        machine-readable strings (`unreachable`, `not_pufferblow`,
        `self_join`) so the route layer can pick its own HTTP
        status; `server_info` carries the remote's
        `/api/v1/system/server-info` payload on success so the
        client doesn't have to re-fetch.
        """
        import httpx

        canonical = self._normalize_target_domain(target)
        if not canonical:
            return False, "invalid_target", None

        own_host_port = instance_id_of(self.config)
        if canonical == own_host_port:
            return False, "self_join", None

        # Probe the target. Prefer https for the validation call but
        # fall back to http for localhost / RFC1918 addresses since
        # operators commonly run those without TLS. A 2s connect
        # cap + 4s overall keeps a dead target from blocking the
        # join request for the user.
        url_candidates = (
            [f"http://{canonical}/api/v1/system/server-info"]
            if (canonical.startswith(("127.", "localhost", "10.", "192.168.")))
            else [
                f"https://{canonical}/api/v1/system/server-info",
                f"http://{canonical}/api/v1/system/server-info",
            ]
        )

        server_info: dict | None = None
        for url in url_candidates:
            try:
                response = httpx.get(
                    url,
                    timeout=httpx.Timeout(connect=2.0, read=4.0, write=2.0, pool=2.0),
                )
            except (httpx.ConnectError, httpx.TimeoutException, httpx.ReadError):
                continue
            if response.status_code != 200:
                continue
            try:
                payload = response.json()
            except ValueError:
                continue
            server_info = (
                payload.get("server_info") if isinstance(payload, dict) else None
            )
            if server_info:
                break

        if server_info is None:
            return False, "unreachable", None
        if not isinstance(server_info, dict) or "server_id" not in server_info:
            return False, "not_pufferblow", None

        # Use the remote's self-declared server_id (since v1.0 that
        # IS its host:port, but we trust the remote's spelling over
        # ours in case it returns a longer FQDN or different port
        # mapping than the URL we probed).
        joined_id = str(server_info["server_id"])
        self.database_handler.add_joined_server(user_id=user_id, server_id=joined_id)
        return True, None, server_info

    def leave_server(self, user_id: str, target: str) -> tuple[bool, str | None]:
        """Drop a remote instance from the user's joined-servers list.

        Refuses to leave the user's home instance — the home server
        carries the user's account and presence data, and leaving
        is meaningless there. The home instance is the user's
        `origin_server` field.
        """
        canonical = self._normalize_target_domain(target)
        if not canonical:
            return False, "invalid_target"

        user = self.database_handler.get_user(user_id=user_id)
        if user is None:
            return False, "user_not_found"
        if str(user.origin_server) == canonical:
            return False, "cannot_leave_home"

        self.database_handler.remove_joined_server(user_id=user_id, server_id=canonical)
        return True, None

    def list_users(self, viewer_user_id: str, auth_token: str) -> list[dict]:
        """
        Fetch a list of metadata about all the existing
        users in the server

        Args:
            `viewer_user_id` (str): The user's `user_id`.
            `auth_token` (str): The user's `auth_token`.

        Returns:
            list[dict]: A list of user's metadata dicts.
        """
        users = []

        everyone = self.database_handler.get_listed_users()

        # One list is one request: people with the same roles resolve to the same thing, so each set of roles is looked up
        # once for the whole list instead of once per person (that was ~5 cache reads for each of hundreds of members).
        # The accounts, bans and timeouts are read once too.
        shared: dict = {
            "users": everyone,
            "restrictions": self.database_handler.get_all_restrictions(),
        }
        for user_id in everyone:
            # The token is the viewer's: it is the account owner's token for their own entry and for nobody else's.
            is_account_owner = str(user_id) == str(viewer_user_id)

            user_data = self.user_profile(
                user_id=user_id, is_account_owner=is_account_owner, shared=shared
            )
            users.append(user_data)

        logger.info(
            info.INFO_REQUEST_USERS_LIST(
                viewer_user_id=viewer_user_id, auth_token=auth_token
            )
        )

        return users

    def list_members(self, **page) -> dict:
        """One page of the member list for the people who look after it (see ``DatabaseMembersMixin.members_page``)."""
        found = self.database_handler.members_page(**page)
        resolved: dict[tuple, list[dict]] = {}
        names = self.database_handler.usernames_of(
            {r.banned_by for _, r in found["rows"] if r and r.banned_by}
            | {r.timeout_by for _, r in found["rows"] if r and r.timeout_by}
        )
        members = []
        for user, restriction in found.pop("rows"):
            role_ids = tuple(user.roles_ids or []) or (DEFAULT_ROLE_ID,)
            if role_ids not in resolved:
                resolved[role_ids] = self._resolve_roles(role_ids)
            state = moderation_state(restriction)
            by = restriction and (
                restriction.banned_by if state["is_banned"] else restriction.timeout_by
            )
            members.append(
                {
                    "user_id": str(user.user_id),
                    "username": user.username,
                    "avatar_url": user.avatar_url or None,
                    "accent_color": user.accent_color,
                    "status": user.status,
                    "origin_server": user.origin_server,
                    "membership_status": user.membership_status or "active",
                    "created_at": _utc(user.created_at),
                    "last_seen": _utc(user.last_seen),
                    "roles_ids": list(user.roles_ids or []),
                    "resolved_roles": resolved[role_ids],
                    "moderation_state": {
                        **state,
                        "by": (
                            names.get(by)
                            if state["is_banned"] or state["is_timed_out"]
                            else None
                        ),
                    },
                }
            )
        return {"members": members, **found}

    def user_profile(
        self,
        user_id: str,
        is_account_owner: bool | None = False,
        viewer_user_id: str | None = None,
        shared: dict | None = None,
    ) -> dict:
        """
        Fetch the user's profile metadata.

        ``shared``: a dict kept by a caller that builds many profiles at once (the member list). Roles are resolved once
        per distinct set of roles and the per-profile log line is skipped, which is what made a long list cost hundreds
        of cache reads.

        Block privacy: when ``viewer_user_id`` is provided and the
        target has the viewer in their ``friend_request_blocks``, we
        scrub the personal-presentation fields (avatar, banner,
        about, status, custom_status, accent_color, banner_color,
        avatar_seed) before serialising. The viewer sees the bare
        username only — same shape they'd see for a never-customised
        account, so the block doesn't announce itself.

        Account-owner reads (``is_account_owner=True``) bypass the
        scrub: the user always sees their own profile in full,
        regardless of who they've blocked.

        Parameters:
            user_id: The user whose profile is being fetched.
            is_account_owner: True when the viewer IS the target.
                Suppresses the block-privacy scrub.
            viewer_user_id: The viewer's user_id. When ``None`` the
                scrub is also suppressed (back-compat with internal
                callers that haven't threaded the viewer through
                yet); these paths should migrate.

        Returns:
            dict: The user's profile metadata in a dict format.
        """
        if shared is not None and "users" in shared:
            user = shared["users"].get(user_id)
        else:
            user = self.database_handler.get_user(user_id=user_id)
        if user is None:
            # An id nobody has (or that is not an id at all): a 404, not a crash.
            raise ApiError(
                ErrorCode.RESOURCE_NOT_FOUND,
                details={"resource": "user", "user_id": str(user_id)[:64]},
            )
        user_data = user.to_dict()

        # Block-privacy scrub. Runs after `to_dict()` so we redact
        # ALREADY-SERIALISED fields (cheaper than re-fetching) and
        # so the scrub list lives in one place rather than
        # branching the query.
        if (
            viewer_user_id
            and not is_account_owner
            and str(viewer_user_id) != str(user_id)
        ):
            try:
                from pufferblow.core.bootstrap import api_initializer as _ai

                if (
                    _ai.friends_manager is not None
                    and _ai.friends_manager.is_viewer_blocked_by(
                        viewer_id=str(viewer_user_id),
                        target_id=str(user_id),
                    )
                ):
                    # Zero out everything except the username +
                    # user_id + origin_server. The result is the
                    # same shape a stranger sees for a brand-new
                    # account — no signal of "you're blocked."
                    REDACT_FIELDS = (
                        "avatar_url",
                        "banner_url",
                        "about",
                        "status",
                        "custom_status",
                        "accent_color",
                        "banner_color",
                        "avatar_seed",
                        "last_seen",
                        "bio",
                    )
                    for field in REDACT_FIELDS:
                        if field in user_data:
                            user_data[field] = None
                    # Status defaults to "offline" elsewhere — match
                    # that so the client doesn't render a stale
                    # online dot.
                    user_data["status"] = "offline"
            except Exception as exc:
                # Fail open: if the block check throws, render the
                # full profile rather than redacting everyone.
                logger.warning(
                    "Block-privacy scrub skipped due to error: {err}",
                    err=str(exc),
                )

        # Process avatar_url and banner_url - they are stored as relative paths (/storage/{hash})
        # and should be returned as-is to work with client's URL construction
        # The client will convert these to full URLs using createFullUrl()

        # Debug logging
        if user_data.get("avatar_url"):
            logger.debug(f"Avatar URL for user {user_id}: {user_data['avatar_url']}")
        if user_data.get("banner_url"):
            logger.debug(f"Banner URL for user {user_id}: {user_data['banner_url']}")

        # Resolve LQIP URLs for the stored avatar / banner so the
        # client can paint a low-quality placeholder on the very
        # first render. Stored URLs are `/storage/{hash}`; the LQIP
        # variant is the same URL with `?variant=lqip` IFF the
        # backend actually generated one. We never invent a LQIP URL
        # for files that don't have one — the client treats a
        # missing field as "skeleton + load full".
        user_data["avatar_lqip_url"] = _resolve_storage_lqip_url(
            user_data.get("avatar_url"), self.database_handler
        )
        user_data["banner_lqip_url"] = _resolve_storage_lqip_url(
            user_data.get("banner_url"), self.database_handler
        )

        # Cleaning up the dict - remove empty strings but keep None/full URLs
        element_to_pop = [data for data in user_data if user_data[data] == ""]
        for data in element_to_pop:
            user_data.pop(data)

        if shared is None:
            resolved_roles = self.get_user_roles(user_id=str(user_data["user_id"]))
            user_data["resolved_roles"] = resolved_roles
            user_data["resolved_privileges"] = sorted(
                self.get_user_privileges(user_id=str(user_data["user_id"]))
            )
        else:
            role_ids = tuple(user.roles_ids or []) or (DEFAULT_ROLE_ID,)
            if role_ids not in shared:
                roles = self._resolve_roles(role_ids)
                shared[role_ids] = (
                    roles,
                    sorted(self._privileges_of(roles)),
                )
            roles, privileges = shared[role_ids]
            # Copies: callers may change what they are given, and it is shared between people.
            user_data["resolved_roles"] = [dict(r) for r in roles]
            user_data["resolved_privileges"] = list(privileges)
        if shared is not None and "restrictions" in shared:
            user_data["moderation_state"] = moderation_state(
                shared["restrictions"].get(str(user_data["user_id"]))
            )
        else:
            user_data["moderation_state"] = self.get_user_moderation_state(
                user_id=str(user_data["user_id"])
            )

        if shared is None:
            logger.info(
                info.INFO_REQUEST_USER_PROFILE(
                    user_data=user_data, viewer_user_id=user_id
                )
            )

        return user_data

    def membership_error(self, user_id: str) -> str | None:
        """The error code to refuse this person with when they are not an active member (waiting, declined, or left), else None.

        One place for every way in (routes, realtime, refreshing a session) to ask, so none of them is a way round it.
        """
        from pufferblow.core.errors import ErrorCode

        user = self.database_handler.get_user(user_id=str(user_id))
        status = (
            (getattr(user, "membership_status", None) or "active")
            if user is not None
            else "active"
        )
        if status == "pending":
            return ErrorCode.AUTH_MEMBERSHIP_PENDING
        if status in ("denied", "remote", "federated"):
            return ErrorCode.AUTH_MEMBERSHIP_DENIED
        if status == "kicked":
            return ErrorCode.AUTH_MEMBERSHIP_REMOVED
        if status == "deleted":
            return ErrorCode.AUTH_INVALID_TOKEN
        return None

    def check_user(
        self,
        user_id: str | None = None,
        username: str | None = None,
        auth_token: str | None = None,
    ) -> bool:
        """
        Check if the user exists or not based on their user_id, username or auth_token

        Args:
            `user_id` (str): The user's `user_id`.
            `auth_token` (str, optional, default: None): The user's `auth_token`, in case it is None, then we are expecting to check only if the `user_id` exists without the check of the user's `auth_token`.

        Returns:
            bool: True is the user exists, otherswise False.
        """
        if user_id is not None:
            # PRE-100K HOT PATH: the original implementation here was
            # `users_id = self.database_handler.get_users_id(); return uuid in users_id`,
            # i.e. a full-table SELECT of every user row on EVERY
            # authenticated request through SecurityMiddleware. At 100K
            # users that is the #1 Postgres killer. The cached
            # `get_user(user_id=...)` path turns the same check into a
            # single keyed memcache read (and a single keyed Postgres
            # read on miss), so existence collapses to "did get_user
            # return a row?".
            try:
                uuid.UUID(str(user_id))
            except (TypeError, ValueError):
                logger.warning(f"Invalid user_id format: {user_id}")
                return False
            return self.database_handler.get_user(user_id=user_id) is not None

        if username is not None:
            # Username existence is only checked at signin/signup time
            # (and a sparse handful of admin paths), not per-request.
            # Route it through `get_user(username=...)` for the same
            # reason — but note that path deliberately skips the cache
            # (see comment in database_handler.get_user) because a
            # stale row could leak a freshly-rotated credential.
            return self.database_handler.get_user(username=username) is not None

        if auth_token is not None:
            is_users_auth_token = self.auth_token_manager.check_users_auth_token(
                user_id=user_id, raw_auth_token=auth_token
            )

            return is_users_auth_token

        return True

    def is_server_owner(
        self, user_id: str | None = None, username: str | None = None
    ) -> bool:
        """
        Check if the user is the owner of the server or not

        Args:
            user_id (str): The user's user_id.
            username (str, optional): The user's username.

        Returns:
            bool: True if the user is the server owner, otherwise False
        """
        user_data = (
            self.database_handler.get_user(user_id=user_id)
            if user_id is not None
            else self.database_handler.get_user(username=username)
        )

        # Check if 'owner' role is in the user's roles_ids
        return OWNER_ROLE_ID in user_data.roles_ids if user_data.roles_ids else False

    def delete_account(self, user_id: str) -> None:
        """Erase an account the person no longer wants (only they can ask).

        The name, picture, bio, password, sign-ins, friends and keys are gone; the row stays under a name nobody can take,
        so the messages they wrote keep their place in the conversation (shown as "Deleted user").
        """
        ghost = f"{DELETED_PREFIX}{uuid.UUID(str(user_id)).hex[:8]}"
        self.database_handler.erase_account(
            user_id=str(user_id),
            ghost_name=ghost,
            avatar_url=default_avatar_url(str(user_id)),
            banner_url=default_banner_url(str(user_id)),
        )

    def get_user_role_ids(self, user_id: str) -> list[str]:
        """Return normalized role ids for a user."""
        user_data = self.database_handler.get_user(user_id=user_id)
        role_ids = list(user_data.roles_ids or [])
        return role_ids or [DEFAULT_ROLE_ID]

    def get_user_roles(self, user_id: str) -> list[dict]:
        """Return resolved role payloads for a user."""
        return self._resolve_roles(self.get_user_role_ids(user_id=user_id))

    def _resolve_roles(self, role_ids) -> list[dict]:
        """The payloads for these role ids (an unknown id is skipped)."""
        resolved_roles: list[dict] = []
        for role_id in role_ids:
            role = self.database_handler.get_role(role_id=role_id)
            if role is None:
                continue
            resolved_roles.append(
                {
                    "role_id": role.role_id,
                    "role_name": role.role_name,
                    "privileges_ids": list(role.privileges_ids or []),
                    "is_system": self.database_handler.is_system_role(role.role_id),
                    "badge": effective_badge(
                        role.role_id,
                        getattr(role, "badge", None),
                        role.privileges_ids or [],
                    ),
                }
            )
        return resolved_roles

    def _privileges_of(self, roles: list[dict]) -> set[str]:
        """What these roles allow together, on top of what the default role allows everyone."""
        base = self.database_handler.get_role(role_id=DEFAULT_ROLE_ID)
        privilege_ids = set(base.privileges_ids or []) if base is not None else set()
        for role in roles:
            privilege_ids.update(role.get("privileges_ids") or [])
        return privilege_ids

    def get_user_privileges(self, user_id: str) -> set[str]:
        """Return the effective privilege set for a user.

        Cached per user_id (60s TTL). Called from `has_privilege`
        which fires from every privileged route via
        `dependencies.require_privilege`. The uncached path issues
        N+1 SELECTs (one per role) on every authorized request;
        caching collapses it to a single memcache hit.

        Invalidate via `_invalidate_user_privileges_cache(user_id)`
        from anything that mutates `users.roles_ids` or the privilege
        list inside one of the user's roles.
        """
        database_uri = str(self.database_handler.database_engine.url)
        if not database_uri.startswith("sqlite://"):
            from pufferblow.core.cache.memcache import get_cache, user_privileges_key

            cache = get_cache(self.database_handler.config)
            key = user_privileges_key(str(user_id))
            cached = cache.get(key)
            if cached is not None:
                # Stored as a list (pickle-friendly) — rehydrate to a
                # set for the caller's contract.
                return set(cached)

        privilege_ids = self._privileges_of(self.get_user_roles(user_id=user_id))

        if not database_uri.startswith("sqlite://"):
            from pufferblow.core.cache.memcache import (
                get_cache,
                jittered_ttl,
                user_privileges_key,
            )

            get_cache(self.database_handler.config).set(
                user_privileges_key(str(user_id)),
                list(privilege_ids),
                ttl=jittered_ttl(60),
            )

        return privilege_ids

    def has_privilege(self, user_id: str, privilege_id: str) -> bool:
        """Check whether a user has a resolved privilege."""
        return privilege_id in self.get_user_privileges(user_id=user_id)

    def get_user_moderation_state(self, user_id: str) -> dict:
        """Whether someone is banned or timed out right now, and why.

        Cached per user_id (60s TTL): every authenticated request asks through `dependencies.get_current_user`. The
        moderation routes call `invalidate_user_moderation_state(user_id)`, so a ban / unban / timeout / clear takes
        effect on the next request, not after the TTL.
        """
        # SQLite (test harness) skips the cache — same rationale as
        # database_handler.get_user.
        database_uri = str(self.database_handler.database_engine.url)
        if database_uri.startswith("sqlite://"):
            return moderation_state(self.database_handler.get_restriction(user_id))

        from pufferblow.core.cache.memcache import (
            get_cache,
            jittered_ttl,
            moderation_state_key,
        )

        cache = get_cache(self.database_handler.config)
        key = moderation_state_key(str(user_id))
        cached = cache.get(key)
        if cached is not None:
            return cached
        result = moderation_state(self.database_handler.get_restriction(user_id))
        # Short TTL bounds staleness if a moderation write happens
        # in another worker without invalidating us. Jitter avoids
        # synchronized refills across workers.
        cache.set(key, result, ttl=jittered_ttl(60))
        return result

    def invalidate_user_moderation_state(self, user_id: str) -> None:
        """Drop the cached moderation state for `user_id`.

        Call this from every moderation route that writes an audit
        entry against the target user (ban / unban / timeout /
        timeout-cleared). Without this the cache would shadow the
        write for up to 60s.
        """
        database_uri = str(self.database_handler.database_engine.url)
        if database_uri.startswith("sqlite://"):
            return
        from pufferblow.core.cache.memcache import get_cache, moderation_state_key

        get_cache(self.database_handler.config).delete(
            moderation_state_key(str(user_id))
        )

    def is_banned(self, user_id: str) -> bool:
        """Return whether the user is currently banned."""
        return bool(self.get_user_moderation_state(user_id).get("is_banned"))

    def get_active_timeout_until(self, user_id: str) -> datetime.datetime | None:
        """Return active timeout expiry for a user, if any."""
        timeout_until = self.get_user_moderation_state(user_id).get("timeout_until")
        if not timeout_until:
            return None
        try:
            expires_at = datetime.datetime.fromisoformat(
                str(timeout_until).replace("Z", "+00:00")
            )
        except ValueError:
            return None
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=datetime.UTC)
        return expires_at

    def is_timed_out(self, user_id: str) -> bool:
        """Return whether the user is currently timed out."""
        expires_at = self.get_active_timeout_until(user_id)
        if expires_at is None:
            return False
        return expires_at > datetime.datetime.now(datetime.UTC)

    def update_user_roles(self, target_user_id: str, role_ids: list[str]) -> Users:
        """Replace a user's roles while preserving owner uniqueness semantics."""
        target_user = self.database_handler.get_user(user_id=target_user_id)
        current_role_ids = set(target_user.roles_ids or [])
        normalized_role_ids = list(dict.fromkeys(role_ids or [DEFAULT_ROLE_ID]))

        if (
            OWNER_ROLE_ID in normalized_role_ids
            and OWNER_ROLE_ID not in current_role_ids
        ):
            raise ValueError(
                "The owner role cannot be assigned through role management."
            )

        if (
            OWNER_ROLE_ID in current_role_ids
            and OWNER_ROLE_ID not in normalized_role_ids
        ):
            normalized_role_ids.insert(0, OWNER_ROLE_ID)

        if not normalized_role_ids:
            normalized_role_ids = [DEFAULT_ROLE_ID]

        updated_user = self.database_handler.update_user_roles(
            user_id=target_user_id, role_ids=normalized_role_ids
        )
        if updated_user is None:
            raise ValueError("Target user was not found.")
        return updated_user

    def check_username(self, username: str) -> bool:
        """
        Check if the `username` already exists or not

        Args:
            `username` (str): A `username` to check its existens.

        Returns:
            bool: True is the username exists, otherwise False.
        """
        try:
            usernames = self.database_handler.get_usernames()
        except Exception:
            return False

        return username in usernames

    def check_user_password(self, user_id: str, password: str) -> bool:
        """
        Check if the given `password` matches the user's saved hashed `password`

        Args:
            `user_id` (str): The user's `user_id`.
            `password` (str): The user's `password`.

        Returns:
            bool: True if the given `password` matches the user's saved hashed `password`, otherwise False.
        """
        user_data = self.database_handler.get_user(user_id=user_id)
        return self._password_matches(
            user_id=user_id, stored=user_data.password, given=password
        )

    def update_username(self, user_id: str, new_username: str) -> None:
        """
        Update a user's `username`

        Args:
            `user_id` (str): The user's `user_id`.
            `new_username` (str): The new user's `username`.

        Returns:
            `None`.
        """
        from pufferblow.services.notifications.notifications_manager import (
            is_reserved_username,
        )

        if is_reserved_username(new_username):
            raise ValueError(f"The username '{new_username}' is reserved.")

        user_data = self.database_handler.get_user(
            user_id=user_id,
        )
        old_username = user_data.username
        if new_username == old_username:
            return

        # Update the username
        self.database_handler.update_username(
            user_id=user_id, new_username=new_username
        )
        logger.info(
            info.INFO_UPDATE_USERNAME(
                user_id=user_id, old_username=old_username, new_username=new_username
            )
        )

    def update_user_status(self, user_id: str, status: str) -> bool:
        """
        Update the user's `status`

        Args:
            `status` (str): The new status value.

        Returns:
            bool: `True` if status changed and was persisted, otherwise `False`.

        Raises:
            ValueError: If status value is not supported.
        """
        normalized_status = normalize_user_status(status)
        user_data = self.database_handler.get_user(user_id=user_id)

        if user_data.status == normalized_status:
            logger.info(
                info.INFO_USER_STATUS_UPDATE_SKIPPED(
                    user_id=user_id,
                )
            )
            return False

        self.database_handler.update_user_status(
            user_id=user_id, status=normalized_status
        )

        logger.info(
            info.INFO_UPDATE_USER_STATUS(
                user_id=user_id,
                from_status=user_data.status,
                to_status=normalized_status,
            )
        )
        return True

    def update_user_about(self, user_id: str, new_about: str) -> None:
        """
        Update the user's `about` information

        Args:
            user_id (str): The user's `user_id`.
            new_about (str): The new about text.

        Returns:
            None
        """
        self.database_handler.update_user_about(user_id=user_id, new_about=new_about)

    async def update_user_avatar(self, user_id: str, avatar_file) -> tuple[str, bool]:
        """
        Update a user's avatar

        Args:
            user_id (str): The user's `user_id`.
            avatar_file: UploadFile for the avatar

        Returns:
            tuple[str, bool]: (URL of the uploaded avatar, is_duplicate)
        """
        from pufferblow.core.bootstrap import api_initializer

        avatar_url, is_duplicate, _, _, _ = (
            await api_initializer.storage_manager.upload_file(
                file=avatar_file,
                user_id=user_id,
                reference_type="user_avatar",
                force_category="avatars",
                check_duplicates=True,
            )
        )

        self.database_handler.update_user_avatar(
            user_id=user_id, new_avatar_url=avatar_url
        )

        return avatar_url, is_duplicate

    async def send_message_with_sticker(
        self, user_id: str, channel_id: str, sticker_file
    ) -> dict:
        """
        Send a message containing a sticker and add it to the server catalog if new

        Args:
            user_id (str): The sender's user ID
            channel_id (str): Target channel ID
            sticker_file: Sticker file to upload and send

        Returns:
            dict: Message information with catalog data
        """
        import uuid

        from pufferblow.core.bootstrap import api_initializer

        sticker_url, _, _, _, _ = await api_initializer.storage_manager.upload_file(
            file=sticker_file,
            user_id=user_id,
            reference_type="sticker",
            force_category="stickers",
            check_duplicates=False,
        )

        # Add to catalog or increment usage
        sticker_id = self.database_handler.add_sticker_to_catalog(
            sticker_url=sticker_url,
            filename=sticker_file.filename or "unknown",
            uploaded_by=uuid.UUID(user_id),
        )

        # Create the message with sticker
        return {
            "message_type": "sticker",
            "sticker_url": sticker_url,
            "sticker_id": sticker_id,
            "channel_id": channel_id,
            "user_id": user_id,
        }

    async def send_message_with_gif(
        self, user_id: str, channel_id: str, gif_file
    ) -> dict:
        """
        Send a message containing a standalone GIF and add it to the server catalog if new

        Args:
            user_id (str): The sender's user ID
            channel_id (str): Target channel ID
            gif_file: GIF file to upload and send

        Returns:
            dict: Message information with catalog data
        """
        import uuid

        from pufferblow.core.bootstrap import api_initializer

        gif_url, _, _, _, _ = await api_initializer.storage_manager.upload_file(
            file=gif_file,
            user_id=user_id,
            reference_type="gif",
            force_category="gifs",
            check_duplicates=False,
        )

        # Add to catalog or increment usage
        gif_id = self.database_handler.add_gif_to_catalog(
            gif_url=gif_url,
            filename=gif_file.filename or "unknown",
            uploaded_by=uuid.UUID(user_id),
        )

        # Create the message with GIF
        return {
            "message_type": "gif",
            "gif_url": gif_url,
            "gif_id": gif_id,
            "channel_id": channel_id,
            "user_id": user_id,
        }

    def list_server_stickers(self, limit: int = 50, offset: int = 0) -> list[dict]:
        """
        List all available server stickers ordered by usage count

        Args:
            limit (int): Maximum number of stickers to return
            offset (int): Offset for pagination

        Returns:
            list[dict]: List of sticker information
        """
        return self.database_handler.list_server_stickers(limit=limit, offset=offset)

    def list_server_gifs(self, limit: int = 50, offset: int = 0) -> list[dict]:
        """
        List all available server GIFs ordered by usage count

        Args:
            limit (int): Maximum number of GIFs to return
            offset (int): Offset for pagination

        Returns:
            list[dict]: List of GIF information
        """
        return self.database_handler.list_server_gifs(limit=limit, offset=offset)

    async def update_user_banner(self, user_id: str, banner_file) -> tuple[str, bool]:
        """
        Update a user's banner

        Args:
            user_id (str): The user's `user_id`.
            banner_file: UploadFile for the banner

        Returns:
            tuple[str, bool]: (URL of the uploaded banner, is_duplicate)
        """
        from pufferblow.core.bootstrap import api_initializer

        banner_url, is_duplicate, _, _, _ = (
            await api_initializer.storage_manager.upload_file(
                file=banner_file,
                user_id=user_id,
                reference_type="user_banner",
                force_category="banners",
                check_duplicates=True,
            )
        )

        self.database_handler.update_user_banner(
            user_id=user_id, new_banner_url=banner_url
        )

        return banner_url, is_duplicate

    def update_user_password(self, user_id: str, new_password: str) -> None:
        """
        Update a user's `password`

        Args:
            `user_id` (srt): The user's `user_id`.
            `new_password` (srt): The new user's `password`.
            `old_password` (str): The old user's `password`.

        Returns:
            `None`.
        """
        if self._is_sqlite():
            # The test database keeps a digest and no keys (see `DatabaseHandler.sign_up`).
            ciphered_new_password = hash_password(new_password)
        else:
            ciphered_new_password, key = self.encrypt_manager.encrypt(data=new_password)
            ciphered_new_password = base64.b64encode(ciphered_new_password).decode(
                "ascii"
            )

            key.user_id = user_id
            key.associated_to = "password"

            self.database_handler.update_key(key)
        self.database_handler.update_user_password(
            user_id=user_id, ciphered_new_password=ciphered_new_password
        )

        logger.info(
            info.INFO_UPDATE_USER_PASSWORD(
                user_id=user_id, hashed_new_password=ciphered_new_password
            )
        )

    def _encrypt_data(
        self, user_id: str, data: str, associated_to: str, algo_type: str
    ) -> str:
        """
        Encrypt the given `data`

        Args:
            user_id` (str): The user's `user_id`.
            data` (str): The `data` to encrypt.
            associated_to` (str): What will the derived `key` will be used to encrypt ("username", "auth_token").
            algo_type` (str): Type of algorithm to use to encrypt ("AES", "bcrypt").

        Returns:
            str: Encrypted version of the given `data`.
        """
        # For SQLite tests, skip encryption and just return a hashed version
        # since we don't have the keys table in test setup
        database_uri = str(self.database_handler.database_engine.url)
        if database_uri.startswith("sqlite://"):
            import hashlib

            # Return a base64-encoded hash for consistent format
            hashed_data = hashlib.sha256(data.encode()).digest()
            ciphered_data = base64.b64encode(hashed_data).decode("ascii")
            logger.debug(f"DEBUG_{associated_to.upper()}_SIMULATED_ENCRYPTED")
            return ciphered_data

        ciphered_data, key = self.encrypt_manager.encrypt(data)

        ciphered_data = base64.b64encode(ciphered_data).decode("ascii")

        key.associated_to = associated_to
        key.user_id = user_id

        if key.associated_to == "username":
            logger.debug(
                debug.DEBUG_USERNAME_ENCRYPTED(
                    username=data, encrypted_username=ciphered_data
                )
            )
        elif key.associated_to == "auth_token":
            logger.debug(
                debug.DEBUG_NEW_AUTH_TOKEN_HASHED(
                    auth_token=data, hashed_auth_token=ciphered_data, key=key
                )
            )
        elif key.associated_to == "password":
            logger.debug(
                debug.DEBUG_NEW_PASSWORD_HASHED(
                    password=data, hashed_password=ciphered_data
                )
            )

        self.database_handler.save_keys(key=key)

        return ciphered_data

    def _decrypt_data(self, user_id: str, data: str, associated_to: str) -> str:
        """
        Decrypt the given `data`

        Args:
            `user_id` (str): The user's `user_id`.
            `data` (str): The `data` to decrypt.
            `associated_to` (str): What was the encryption key used to encrypt ("username").

        Returns:
            str: The decrypted version of the `data`.
        """
        # For SQLite tests, skip decryption and just return a hashed version of the data
        # to match what we did in encryption, since we don't have keys
        database_uri = str(self.database_handler.database_engine.url)
        if database_uri.startswith("sqlite://"):

            # Decode the base64 hash back and return it (for testing purposes)
            try:
                base64.b64decode(data)
                # Since SHA256 was used in encryption, we'll just return this as the "decrypted" form
                logger.debug(f"DEBUG_{associated_to.upper()}_SIMULATED_DECRYPTED")
                return data  # Return as-is for simplicity in tests
            except Exception:
                return data  # If decode fails, return as-is

        key = self.database_handler.get_keys(
            user_id=str(user_id), associated_to=associated_to
        )

        data = base64.b64decode(data)

        decrypted_data = self.encrypt_manager.decrypt(
            ciphertext=data, key=key.key_value, iv=key.iv
        )

        if associated_to == "username":
            logger.debug(
                debug.DEBUG_USERNAME_DECRYPTED(
                    encrypted_username=data, decrypted_username=decrypted_data
                )
            )

        return decrypted_data

    def _generate_user_id(self, username: str) -> str:
        """
        Generate a unique `user_id` based of the user's `username`

        Args:
            `username` (str): The user's `username`.

        Returns:
            str: The generated `user_id`.
        """
        username = f"{username}{''.join(list(random.choices(string.ascii_letters, k=10)))}"  # Adding random charachters to the username

        hashed_username_salt = hashlib.md5(username.encode()).hexdigest()
        generated_uuid = uuid.uuid5(uuid.NAMESPACE_DNS, hashed_username_salt)

        logger.debug(debug.DEBUG_NEW_USER_ID_GENERATED(user_id=str(generated_uuid)))

        return str(generated_uuid)
