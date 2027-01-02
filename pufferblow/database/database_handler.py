import sqlalchemy
from loguru import logger
from sqlalchemy import text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from pufferblow.core.config.config_model import Config
from pufferblow.core.security.encrypt import Encrypt
from pufferblow.database.mixins.activitypub_mixin import DatabaseActivityPubMixin
from pufferblow.database.mixins.audit_mixin import DatabaseAuditMixin
from pufferblow.database.mixins.boot_upgrades_mixin import DatabaseBootUpgradesMixin
from pufferblow.database.mixins.channel_org_mixin import DatabaseChannelOrgMixin
from pufferblow.database.mixins.channels_mixin import DatabaseChannelsMixin
from pufferblow.database.mixins.community_mixin import DatabaseCommunityMixin
from pufferblow.database.mixins.delivery_mixin import DatabaseDeliveryMixin
from pufferblow.database.mixins.dm_members_mixin import DatabaseDmMembersMixin
from pufferblow.database.mixins.federation_mixin import DatabaseFederationMixin
from pufferblow.database.mixins.health_mixin import DatabaseHealthMixin
from pufferblow.database.mixins.identity_keys_mixin import DatabaseIdentityKeysMixin
from pufferblow.database.mixins.members_mixin import DatabaseMembersMixin
from pufferblow.database.mixins.messages_mixin import DatabaseMessagesMixin
from pufferblow.database.mixins.metrics_files_mixin import DatabaseMetricsFilesMixin
from pufferblow.database.mixins.notifications_mixin import DatabaseNotificationsMixin
from pufferblow.database.mixins.overview_mixin import DatabaseOverviewMixin
from pufferblow.database.mixins.payload_mixin import DatabasePayloadMixin
from pufferblow.database.mixins.pings_mixin import DatabasePingsMixin
from pufferblow.database.mixins.protocol_mixin import DatabaseProtocolMixin
from pufferblow.database.mixins.realtime_bus_mixin import DatabaseRealtimeBusMixin
from pufferblow.database.mixins.recovery_mixin import DatabaseRecoveryMixin
from pufferblow.database.mixins.roles_mixin import DatabaseRolesMixin
from pufferblow.database.mixins.runtime_config_mixin import DatabaseRuntimeConfigMixin
from pufferblow.database.mixins.server_access_mixin import DatabaseServerAccessMixin
from pufferblow.database.mixins.server_mixin import DatabaseServerMixin
from pufferblow.database.mixins.stickers_mixin import DatabaseStickersMixin
from pufferblow.database.mixins.tokens_and_keys_mixin import DatabaseTokensAndKeysMixin
from pufferblow.database.mixins.users_mixin import DatabaseUsersMixin
from pufferblow.database.tables.bot_commands import (  # noqa: F401  (registers the table)
    BotCommands,
)
from pufferblow.database.tables.bots import (  # noqa: F401  (registers the table)
    Bots,
)
from pufferblow.database.tables.command_idempotency import (  # noqa: F401  (registers the table)
    CommandIdempotency,
)
from pufferblow.database.tables.declarative_base import Base
from pufferblow.database.tables.interaction_replies import (  # noqa: F401  (registers the table)
    InteractionReplies,
)
from pufferblow.database.tables.media_sfu_instances import (  # noqa: F401  (registers the table)
    MediaSFUInstance,
)
from pufferblow.database.tables.security_ledger import (  # noqa: F401  (so create_all makes the table)
    SecurityLedger,
)


class DatabaseHandler(
    DatabasePingsMixin,
    DatabaseStickersMixin,
    DatabaseNotificationsMixin,
    DatabaseActivityPubMixin,
    DatabaseTokensAndKeysMixin,
    DatabaseMessagesMixin,
    DatabaseRolesMixin,
    DatabaseChannelsMixin,
    DatabaseServerMixin,
    DatabaseUsersMixin,
    DatabaseBootUpgradesMixin,
    DatabaseRealtimeBusMixin,
    DatabaseRuntimeConfigMixin,
    DatabaseMetricsFilesMixin,
    DatabaseAuditMixin,
    DatabaseProtocolMixin,
    DatabaseHealthMixin,
    DatabaseChannelOrgMixin,
    DatabaseFederationMixin,
    DatabaseIdentityKeysMixin,
    DatabaseDeliveryMixin,
    DatabasePayloadMixin,
    DatabaseDmMembersMixin,
    DatabaseServerAccessMixin,
    DatabaseCommunityMixin,
    DatabaseMembersMixin,
    DatabaseRecoveryMixin,
    DatabaseOverviewMixin,
):
    """Database handler for PufferBlow's API"""

    def __init__(
        self,
        database_engine: sqlalchemy.create_engine,
        encrypt_manager: Encrypt,
        config: Config,
    ) -> None:
        self.database_engine = database_engine
        self.database_session = sessionmaker(
            bind=self.database_engine, expire_on_commit=False
        )
        self.encrypt_manager = encrypt_manager
        self.config = config

        self.setup_tables(base=Base)

    def check_connection(self) -> tuple[bool, str | None]:
        """Live connectivity probe: can we actually reach the database right now?

        Unlike `is_ready("database_handler")` (which only checks that this
        object was constructed at boot), this opens a real connection and
        runs `SELECT 1` — so it correctly reports a DB that went down
        *after* a successful boot (crash, network partition, connection
        drop). Used by `/healthz` and `/readyz` so an offline database is
        actually surfaced instead of masked by a non-None object.

        Never raises: returns `(False, "<reason>")` on any failure so a
        health-check route can report it rather than 500.
        """
        try:
            with self.database_engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return True, None
        except Exception as exc:
            return False, str(exc)

    def _invalidate_user_cache(self, user_id: str) -> None:
        """Drop a cached `Users` row after a mutation.

        Cache TTL is 60s, so without invalidation a fresh write
        wouldn't be visible to other workers (or this worker, post-
        commit) for up to a minute. Hot mutations (status,
        appearance, username) call this so the next `get_user` reads
        the fresh row from Postgres and re-caches it.

        Cold mutations (admin actions, federated rewrites) rely on
        the TTL alone — calling invalidate everywhere would be
        defensive but the staleness window is bounded and harmless.
        """
        from pufferblow.core.cache.memcache import get_cache, user_key

        get_cache(self.config).delete(user_key(str(user_id)))

    def _invalidate_server_cache(self) -> None:
        """Drop the cached singleton Server row after a mutation."""
        from pufferblow.core.cache.memcache import get_cache, server_key

        get_cache(self.config).delete(server_key())

    def _invalidate_server_settings_cache(self) -> None:
        """Drop the cached ServerSettings row in both tiers.

        Called from `update_server_settings`. The in-process LRU in
        this worker is dropped synchronously; other workers' local
        tiers fall through to memcache (which we just emptied) on
        their next read, within their 5-second TTL.
        """
        from pufferblow.core.cache.memcache import (
            get_cache,
            get_local_cache,
            server_settings_key,
        )

        key = server_settings_key()
        get_cache(self.config).delete(key)
        get_local_cache().delete(key)

    def _invalidate_blocked_ip_cache(self, ip: str) -> None:
        """Drop the per-IP blocked-IP cache sentinel.

        Called from every mutation site that flips an IP's blocked
        state (`save_blocked_ip_to_blocked_ips`, `delete_blocked_ip`)
        so a manual unblock takes effect on the next request, not
        after the 60s TTL.
        """
        from pufferblow.core.cache.memcache import blocked_ip_key, get_cache

        get_cache(self.config).delete(blocked_ip_key(ip))

    def _invalidate_channel_cache(self, channel_id: str) -> None:
        """Drop the cached `Channels` row after a mutation."""
        from pufferblow.core.cache.memcache import channel_key, get_cache

        get_cache(self.config).delete(channel_key(str(channel_id)))

    def _invalidate_role_cache(self, role_id: str) -> None:
        """Drop the cached `Roles` row after a mutation.

        Unlike the derived per-user privilege cache (which deliberately
        accepts a TTL-bound staleness window rather than scanning every
        user — see `update_role`), the role_id here is already known
        exactly, so invalidating it is a single cheap delete.
        """
        from pufferblow.core.cache.memcache import get_cache, role_key

        get_cache(self.config).delete(role_key(str(role_id)))

    def _invalidate_user_privileges_cache(self, user_id: str) -> None:
        """Drop the cached privilege set for a user.

        Called from anything that mutates the user's `roles_ids` or
        the privilege catalog inside one of those roles.
        """
        from pufferblow.core.cache.memcache import get_cache, user_privileges_key

        get_cache(self.config).delete(user_privileges_key(str(user_id)))

    def setup_tables(self, base: DeclarativeBase) -> None:
        """Create the tables, then bring an older database up to date."""
        try:
            with self.database_engine.connect():
                logger.debug("Database connection successful")
            base.metadata.create_all(self.database_engine)
            self._add_upload_limit_columns()
            self._ensure_default_server_settings()
            self._ensure_default_runtime_config()
        except Exception as exc:
            logger.error("PostgreSQL table creation failed: {}", exc)
            raise
        self._upgrade_older_database()

    # ActivityPub

    # --- Message reactions -----------------------------------------------

    # --- Notifications ---------------------------------------------------

    # --- Notification preferences ---------------------------------------

    # =========================================================================
    # Ping methods
    # =========================================================================

    # Chart Data Methods for Background Tasks
