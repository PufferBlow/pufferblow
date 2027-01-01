"""Application bootstrap and shared object wiring for API and CLI runtimes."""

import sys

from loguru import logger

from pufferblow.core.config.config_handler import ConfigHandler
from pufferblow.core.config.config_model import Config
from pufferblow.core.security.encrypt import Encrypt
from pufferblow.core.security.security_checks_handler import SecurityChecksHandler
from pufferblow.database.database import Database
from pufferblow.database.database_handler import DatabaseHandler
from pufferblow.database.schema import search_index
from pufferblow.database.schema.upgrade import run_migrations
from pufferblow.federation.activitypub import ActivityPubManager
from pufferblow.federation.rehome import rehome_outside_files
from pufferblow.realtime.commands.dispatcher import CommandDispatcher
from pufferblow.realtime.commands.handlers import build_registry
from pufferblow.realtime.commands.ratelimit import MemcacheRateLimiter
from pufferblow.realtime.publisher import InProcessPublisher
from pufferblow.realtime.websocket_manager import WebSocketsManager
from pufferblow.services.auth.auth_token_manager import AuthTokenManager
from pufferblow.services.auth.decentralized_auth_manager import DecentralizedAuthManager
from pufferblow.services.background_tasks import BackgroundTasksManager
from pufferblow.services.bots.bot_manager import BotManager
from pufferblow.services.bots.slash_commands import SlashCommands
from pufferblow.services.channels.channels_manager import ChannelsManager
from pufferblow.services.friends import FriendsManager
from pufferblow.services.instance.server_manager import ServerManager
from pufferblow.services.messages.attachments import store_attachments
from pufferblow.services.messages.messages_manager import MessagesManager
from pufferblow.services.messages.policy import message_policy
from pufferblow.services.messages.service import MessageService
from pufferblow.services.notifications import NotificationsManager
from pufferblow.services.pings import PingManager
from pufferblow.services.principals.authorizer import Authorizer
from pufferblow.services.principals.resolver import (
    AnyPrincipalResolver,
    BotPrincipalResolver,
    UserPrincipalResolver,
)
from pufferblow.services.stickers.across_servers import OutsideStickers
from pufferblow.services.stickers.stickers_manager import StickersManager
from pufferblow.services.users.user_manager import UserManager
from pufferblow.storage.staging import UploadStaging
from pufferblow.voice import DmCallManager, VoiceSessionManager

try:
    from pufferblow.storage.storage_manager import StorageManager

    STORAGE_AVAILABLE = True
    STORAGE_IMPORT_ERROR = None
except ImportError as storage_import_error:
    STORAGE_AVAILABLE = False
    StorageManager = None
    STORAGE_IMPORT_ERROR = storage_import_error


class APIInitializer:
    """
    Lazily initializes and shares API managers used across the application.

    The initializer is intentionally stateful and exposed as a singleton
    (`api_initializer`) so routes and managers share one runtime container.
    """

    def __init__(self) -> None:
        self.config: Config | None = None
        self.encrypt_manager: Encrypt | None = None
        self.database: Database | None = None
        self.database_handler: DatabaseHandler | None = None
        self.server_manager: ServerManager | None = None
        self.auth_token_manager: AuthTokenManager | None = None
        self.user_manager: UserManager | None = None
        self.channels_manager: ChannelsManager | None = None
        self.messages_manager: MessagesManager | None = None
        self.websockets_manager: WebSocketsManager | None = None
        # Command/event protocol (see docs/protocol/v1.md)
        self.authorizer: Authorizer | None = None
        self.user_principal_resolver: UserPrincipalResolver | None = None
        self.bot_principal_resolver: BotPrincipalResolver | None = None
        #: Routes a /ws credential to whichever of the above resolvers understands it.
        self.principal_resolver: AnyPrincipalResolver | None = None
        self.bot_manager: BotManager | None = None
        self.event_publisher: InProcessPublisher | None = None
        self.upload_staging: UploadStaging | None = None
        self.message_service: MessageService | None = None
        self.command_dispatcher: CommandDispatcher | None = None
        self.voice_session_manager: VoiceSessionManager | None = None
        self.storage_manager: StorageManager | None = None
        self.background_tasks_manager: BackgroundTasksManager | None = None
        self.security_checks_handler: SecurityChecksHandler | None = None
        self.notifications_manager: NotificationsManager | None = None
        self.friends_manager: FriendsManager | None = None
        self.dm_call_manager: DmCallManager | None = None
        self.stickers_manager: StickersManager | None = None
        self.outside_stickers: OutsideStickers | None = None
        self.decentralized_auth_manager: DecentralizedAuthManager | None = None
        self.activitypub_manager: ActivityPubManager | None = None
        self.ping_manager: PingManager | None = None
        self.config_handler: ConfigHandler | None = None
        self.is_loaded = False

    def is_ready(self, *components: str) -> bool:
        """Return whether the initializer and selected components are available."""
        if not self.is_loaded:
            return False

        return all(
            getattr(self, component, None) is not None for component in components
        )

    def reset(self) -> None:
        """Dispose current runtime state so the initializer can be reloaded safely."""
        if self.database is not None:
            try:
                if (
                    hasattr(self.database, "database_engine")
                    and self.database.database_engine
                ):
                    self.database.database_engine.dispose()
            except Exception:
                pass

        if self.database_handler is not None:
            try:
                self.database_handler.database_engine.dispose()
            except Exception:
                pass

        self.__init__()

    @staticmethod
    def _is_cli_setup_mode() -> bool:
        """Return whether the process is currently executing CLI setup flow."""
        return len(sys.argv) > 1 and "setup" in sys.argv

    def load_objects(self, database_uri: str | None = None) -> None:
        """
        Initialize shared managers and handlers when they are not loaded yet.

        Args:
            database_uri: Optional database URI override, mainly used by setup.
        """
        resolved_database_uri = database_uri
        current_database_uri = None
        if self.database_handler is not None:
            current_database_uri = str(self.database_handler.database_engine.url)

        if self.is_loaded:
            if (
                resolved_database_uri is None
                or resolved_database_uri == current_database_uri
            ):
                return
            self.reset()

        self.load_config()
        self.encrypt_manager = Encrypt()
        self.load_database(database_uri=resolved_database_uri)

        self.database_handler.initialize_default_data()

        self.server_manager = ServerManager(database_handler=self.database_handler)
        self.auth_token_manager = AuthTokenManager(
            database_handler=self.database_handler, encrypt_manager=self.encrypt_manager
        )
        self.user_manager = UserManager(
            database_handler=self.database_handler,
            auth_token_manager=self.auth_token_manager,
            encrypt_manager=self.encrypt_manager,
            config=self.config,
        )
        self.channels_manager = ChannelsManager(
            database_handler=self.database_handler,
            auth_token_manager=self.auth_token_manager,
            encrypt_manager=self.encrypt_manager,
        )
        self.messages_manager = MessagesManager(
            database_handler=self.database_handler,
            auth_token_manager=self.auth_token_manager,
            user_manager=self.user_manager,
            encrypt_manager=self.encrypt_manager,
        )
        self.websockets_manager = WebSocketsManager(user_manager=self.user_manager)
        self.voice_session_manager = VoiceSessionManager(
            database_handler=self.database_handler,
            auth_token_manager=self.auth_token_manager,
            channels_manager=self.channels_manager,
            websockets_manager=self.websockets_manager,
        )
        # Wire back so websockets_manager can clean up voice sessions on disconnect
        self.websockets_manager.voice_session_manager = self.voice_session_manager

        if STORAGE_AVAILABLE and StorageManager:
            storage_config = {
                "provider": self.config.STORAGE_PROVIDER,
                "storage_path": self.config.STORAGE_PATH,
                "base_url": self.config.STORAGE_BASE_URL,
                "allocated_space_gb": self.config.STORAGE_ALLOCATED_GB,
                "api_host": self.config.API_HOST,
                "api_port": self.config.API_PORT,
                "sse_enabled": self.config.STORAGE_SSE_ENABLED,
                "sse_key": self.config.STORAGE_SSE_KEY,
                "bucket_name": self.config.S3_BUCKET_NAME,
                "region": self.config.S3_REGION,
                "access_key": self.config.S3_ACCESS_KEY,
                "secret_key": self.config.S3_SECRET_KEY,
                "endpoint_url": self.config.S3_ENDPOINT_URL,
            }
            self.storage_manager = StorageManager(
                storage_config=storage_config,
                database_handler=self.database_handler,
            )
            self.storage_manager.update_server_limits()
        else:
            self.storage_manager = None
            logger.warning(
                f"Storage manager not available ({STORAGE_IMPORT_ERROR!r}) - file upload features are disabled."
            )

        self.background_tasks_manager = BackgroundTasksManager(
            database_handler=self.database_handler,
            storage_manager=self.storage_manager,
            config=self.config,
        )

        self.security_checks_handler = SecurityChecksHandler(
            database_handler=self.database_handler,
            user_manager=self.user_manager,
            channels_manager=self.channels_manager,
            auth_token_manager=self.auth_token_manager,
        )
        self.notifications_manager = NotificationsManager(
            database_handler=self.database_handler,
        )
        self.friends_manager = FriendsManager(
            database_handler=self.database_handler,
        )
        self.dm_call_manager = DmCallManager(
            friends_manager=self.friends_manager,
            voice_session_manager=self.voice_session_manager,
            database_handler=self.database_handler,
        )
        # So a dropped connection ends the calls it was in.
        self.websockets_manager.dm_call_manager = self.dm_call_manager
        # Stickers manager — depends on storage_manager + database_handler.
        # If storage isn't available on this instance, sticker writes will
        # 500 at upload time but the read paths (list_active for the picker)
        # still work; the manager check_uploads gracefully via the storage
        # singleton being None. Most production instances have storage.
        self.stickers_manager = StickersManager(
            database_handler=self.database_handler,
            storage_manager=self.storage_manager,
            config=self.config,
        )
        self.decentralized_auth_manager = DecentralizedAuthManager(
            database_handler=self.database_handler
        )
        self.activitypub_manager = ActivityPubManager(
            database_handler=self.database_handler,
            user_manager=self.user_manager,
            messages_manager=self.messages_manager,
            websockets_manager=self.websockets_manager,
        )

        self.ping_manager = PingManager(
            database_handler=self.database_handler,
            websockets_manager=self.websockets_manager,
            activitypub_manager=self.activitypub_manager,
        )
        # Cross-wire so ActivityPubManager can dispatch Ping/PingAck to PingManager
        self.activitypub_manager.ping_manager = self.ping_manager
        self.outside_stickers = OutsideStickers(
            self.activitypub_manager, self.storage_manager, self.config
        )
        self.activitypub_manager.friends_manager = self.friends_manager
        # A call that ends with its person gone is noted in their conversation, which needs the ActivityPub side.
        self.websockets_manager.activitypub_manager = self.activitypub_manager

        self._wire_command_protocol()
        self._rehome_outside_files()

        self.is_loaded = True

    def _rehome_outside_files(self) -> None:
        """Move addresses stored by earlier releases onto this instance (see ``federation/rehome.py``)."""
        try:
            changed = rehome_outside_files(
                self.database_handler,
                base_url=self.activitypub_manager.canonical_base_url(),
                secret=self.config.JWT_SECRET,
            )
        except Exception as exc:
            logger.warning("Could not rewrite stored outside addresses: {}", exc)
        else:
            if changed:
                logger.info("Gave {} stored outside addresses one here", changed)

    def _wire_command_protocol(self) -> None:
        """Build the transport-independent application layer used by /ws commands and HTTP routes."""
        self.websockets_manager.channels_manager = self.channels_manager

        self.authorizer = Authorizer(
            user_manager=self.user_manager, channels_manager=self.channels_manager
        )
        self.voice_session_manager.user_manager = self.user_manager
        self.voice_session_manager.authorizer = self.authorizer
        self.user_principal_resolver = UserPrincipalResolver(
            user_manager=self.user_manager, auth_token_manager=self.auth_token_manager
        )
        self.bot_manager = BotManager(database_handler=self.database_handler)
        self.bot_principal_resolver = BotPrincipalResolver(
            bot_manager=self.bot_manager, user_manager=self.user_manager
        )
        self.principal_resolver = AnyPrincipalResolver(
            self.user_principal_resolver, self.bot_principal_resolver
        )

        if self.database_handler.database_engine.dialect.name == "postgresql":
            # Several workers, one database: events and cache changes travel between them through it.
            from pufferblow.realtime.pg_bus import PostgresPublisher

            self.event_publisher = PostgresPublisher(
                self.websockets_manager, self.database_handler
            )
        else:
            self.event_publisher = InProcessPublisher(
                self.websockets_manager, seq_store=self.database_handler
            )
        self.message_service = MessageService(
            messages_manager=self.messages_manager,
            channels_manager=self.channels_manager,
            database_handler=self.database_handler,
            user_manager=self.user_manager,
            authorizer=self.authorizer,
            policy=message_policy(
                self.database_handler, self.storage_manager, self.config
            ),
            stickers_manager=self.stickers_manager,
            notifications_manager=self.notifications_manager,
        )
        # The per-connection bucket stays in-process (a connection never leaves
        # the worker that accepted it); the per-principal bucket moves to a
        # memcache-backed counter so a principal spread across workers can't
        # multiply its command budget — same fix `RateLimitingMiddleware`
        # already applies to HTTP.
        principal_limiter = MemcacheRateLimiter(self.config)

        policy = message_policy(
            self.database_handler, self.storage_manager, self.config
        )

        async def store_message_attachments(principal, channel_id, files):
            _, max_total_mb = policy()
            return await store_attachments(
                principal, channel_id, files, max_total_mb=max_total_mb
            )

        # Files sent over the socket wait here until the message that carries them is created. Without
        # storage on the instance there is nothing to send them to, so the commands are not offered.
        self.upload_staging = (
            UploadStaging(lambda: policy()[1] * 1024 * 1024)
            if self.storage_manager is not None
            else None
        )

        self.command_dispatcher = CommandDispatcher(
            build_registry(
                messages=self.message_service,
                authorizer=self.authorizer,
                publisher=self.event_publisher,
                dm_peer=self.activitypub_manager.local_dm_peer,
                staging=self.upload_staging,
                store_attachments=store_message_attachments,
                slash_commands=SlashCommands(
                    database_handler=self.database_handler,
                    authorizer=self.authorizer,
                    bot_principals=self.bot_principal_resolver,
                    user_manager=self.user_manager,
                    secret=self.config.JWT_SECRET,
                ),
            ),
            idempotency_store=self.database_handler,
            principal_limiter=principal_limiter,
        )

    def register_background_tasks(self) -> None:
        """Register the periodic tasks. Only a process that serves requests does this: a command must not."""
        self.background_tasks_manager.register_task(
            task_id="storage_cleanup",
            task_func=self.background_tasks_manager.cleanup_storage_orphaned_files,
            interval_hours=24,
            enabled=True,
        )
        self.background_tasks_manager.register_task(
            task_id="auth_token_cleanup",
            task_func=self.background_tasks_manager.cleanup_expired_auth_tokens,
            interval_hours=12,
            enabled=True,
        )
        self.background_tasks_manager.register_task(
            task_id="server_stats_update",
            task_func=self.background_tasks_manager.update_server_statistics,
            interval_minutes=15,
            enabled=True,
        )
        self.background_tasks_manager.register_task(
            task_id="chart_data_update",
            task_func=self.background_tasks_manager.update_chart_data,
            interval_hours=1,
            enabled=True,
        )
        self.background_tasks_manager.register_task(
            task_id="github_releases_check",
            task_func=self.background_tasks_manager.check_github_releases,
            interval_hours=6,
            enabled=True,
        )
        self.background_tasks_manager.register_task(
            task_id="activity_metrics_update",
            task_func=self.background_tasks_manager.update_activity_metrics,
            interval_hours=6,
            enabled=True,
        )
        self.background_tasks_manager.register_task(
            task_id="ping_stale_cleanup",
            task_func=self.background_tasks_manager.expire_stale_pings,
            interval_minutes=5,
            enabled=True,
        )

        # Backup task - always registered, enabled only when configured
        backup_mode = getattr(self.config, "BACKUP_MODE", "file")
        backup_func = (
            self.background_tasks_manager.mirror_database
            if backup_mode == "mirror"
            else self.background_tasks_manager.create_database_backup
        )
        self.background_tasks_manager.register_task(
            task_id="database_backup",
            task_func=backup_func,
            interval_hours=int(getattr(self.config, "BACKUP_SCHEDULE_HOURS", 24)),
            enabled=bool(getattr(self.config, "BACKUP_ENABLED", False)),
        )

        # Disappearing-DM sweeper. Deletes messages whose
        # `expires_at` has passed plus their encryption-key rows.
        # 5-minute interval is conservative — the user-visible
        # latency between "expires_at" and "actually gone" is at
        # most this interval, which is well inside the user's
        # mental model of "disappears around the 24h mark."
        self.background_tasks_manager.register_task(
            task_id="command_idempotency_purge",
            task_func=self.background_tasks_manager.purge_command_idempotency_keys,
            interval_hours=6,
            enabled=True,
        )
        self.background_tasks_manager.register_task(
            task_id="dm_disappearing_sweep",
            task_func=self.background_tasks_manager.sweep_expired_dms,
            interval_minutes=5,
            enabled=True,
        )

    def load_database(self, database_uri: str | None = None) -> None:
        """
        Initialize database and database handler.

        Args:
            database_uri: Optional database URI override.
        """
        if self.config is None and database_uri is None:
            self.load_config()

        resolved_database_uri = database_uri
        if resolved_database_uri is None and self.config_handler is not None:
            resolved_database_uri = self.config_handler.resolve_database_uri()

        if resolved_database_uri is None:
            raise RuntimeError(
                "No bootstrap database URI found. Run `pufferblow setup` first."
            )

        self.database = Database(database_uri=resolved_database_uri)

        database_engine = self.database.create_database_engine_instance()
        self.database_handler = DatabaseHandler(
            database_engine=database_engine,
            encrypt_manager=self.encrypt_manager,
            config=self.config,
        )
        # DatabaseHandler.__init__ (above) already ran create_all + the
        # hand-rolled `_apply_*_migration` methods, so the schema is at its
        # pre-Alembic "current" state by this point. Alembic takes over for
        # schema changes from here on — this runs it automatically against
        # that same engine, so nobody ever types `alembic upgrade head`.
        run_migrations(database_engine)
        # A migration may have changed the settings row, which was cached before it ran.
        self.database_handler._invalidate_server_settings_cache()
        self._check_search_key(database_engine)
        if self.config_handler is not None:
            self.config_handler.hydrate_config_from_database(
                database_handler=self.database_handler,
                config=self.config,
            )

    def _check_search_key(self, database_engine) -> None:
        """Say so if the search index was built with another key, which leaves search finding nothing."""
        try:
            with database_engine.connect() as connection:
                if search_index.built_with_current_key(connection):
                    return
        except Exception as exc:
            logger.warning("Could not check the search key: {err}", err=str(exc))
            return
        logger.error(
            "The search index was built with a different key, so older messages will not be found. "
            "Run `pufferblow migrate --backfill-search`, or restore the previous search key."
        )

    def load_config(self) -> None:
        """Load minimal bootstrap config from environment."""
        self.config_handler = ConfigHandler()
        self.config = self.config_handler.build_bootstrap_config()
        if not self.config_handler.check_config() and not self._is_cli_setup_mode():
            logger.error(
                "No bootstrap database URI found. "
                "Run `pufferblow setup` before starting the server."
            )


api_initializer: APIInitializer = APIInitializer()
