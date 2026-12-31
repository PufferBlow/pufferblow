from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import secrets
import threading
import uuid
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import and_, desc, func, select, text, update

from pufferblow.core.config.config_model import instance_id_of
from pufferblow.core.errors import ApiError, ErrorCode
from pufferblow.database.database_handler import DatabaseHandler
from pufferblow.database.tables.media_sfu_instances import MediaSFUInstance
from pufferblow.database.tables.voice_sessions import (
    VoiceJoinToken,
    VoiceSession,
    VoiceSessionEvent,
    VoiceSessionParticipant,
)
from pufferblow.realtime.websocket_manager import WebSocketsManager
from pufferblow.services.auth.auth_token_manager import AuthTokenManager
from pufferblow.services.channels.channels_manager import ChannelsManager
from pufferblow.services.principals.principal import Principal

#: First half of the lock taken while someone joins a voice channel (the other half is the channel).
_JOIN_LOCK_KEY = 727_002


class VoiceSessionManager:
    """Control-plane manager for SFU-based channel voice sessions."""

    def __init__(
        self,
        database_handler: DatabaseHandler,
        auth_token_manager: AuthTokenManager,
        channels_manager: ChannelsManager,
        websockets_manager: WebSocketsManager,
    ) -> None:
        """Initialize manager state and runtime config."""
        self.database_handler = database_handler
        self.auth_token_manager = auth_token_manager
        self.channels_manager = channels_manager
        self.websockets_manager = websockets_manager
        #: Both set once built (see ``APIInitializer._wire_command_protocol``).
        self.user_manager = None
        self.authorizer = None

        cfg = self.database_handler.config

        self.voice_backend = getattr(cfg, "VOICE_BACKEND", "sfu").lower()
        self.join_token_ttl_seconds = int(
            getattr(cfg, "RTC_JOIN_TOKEN_TTL_SECONDS", 60)
        )
        self.join_secret = (
            getattr(cfg, "RTC_JOIN_SECRET", None) or self.auth_token_manager.jwt_secret
        )
        self.internal_secret = (
            getattr(cfg, "RTC_INTERNAL_SECRET", None) or self.join_secret
        )
        self.bootstrap_secret = (
            getattr(cfg, "RTC_BOOTSTRAP_SECRET", None) or self.internal_secret
        )
        self.bootstrap_signature_ttl_seconds = 120
        self._bootstrap_nonce_lock = threading.Lock()
        self._bootstrap_seen_nonces: dict[str, int] = {}
        self.signaling_url = self._normalize_signaling_url(
            getattr(cfg, "RTC_SIGNALING_URL", None) or self._default_signaling_url()
        )
        # How long a media-sfu instance can go without a heartbeat before
        # it's treated as dead and excluded from selection/picked around.
        self.instance_heartbeat_stale_seconds = int(
            getattr(cfg, "RTC_SFU_INSTANCE_STALE_SECONDS", 30)
        )

    def _instance_id(self) -> str:
        """Return canonical local instance identifier."""
        return instance_id_of(self.database_handler.config)

    def _default_signaling_url(self) -> str:
        """Build fallback public signaling url if explicit env/config is missing."""
        cfg = self.database_handler.config
        host = getattr(cfg, "API_HOST", "127.0.0.1")
        if host in {"0.0.0.0", "::"}:
            host = "127.0.0.1"
        return f"ws://{host}:8787/rtc/v1/ws"

    def _default_internal_api_base(self) -> str:
        """Build fallback internal API base URL for SFU callbacks."""
        cfg = self.database_handler.config
        host = getattr(cfg, "API_HOST", "127.0.0.1")
        if host in {"0.0.0.0", "::"}:
            host = "127.0.0.1"
        port = int(getattr(cfg, "API_PORT", 7575))
        return f"http://{host}:{port}/api/internal/v1/voice"

    @staticmethod
    def _normalize_signaling_url(raw_url: str) -> str:
        """Normalize configured SFU signaling URL to the current websocket route."""
        trimmed = str(raw_url or "").strip()
        if not trimmed:
            raise ValueError("RTC signaling URL cannot be empty")

        candidate = trimmed
        if "://" not in candidate:
            candidate = f"ws://{candidate.lstrip('/')}"
        elif candidate.startswith("http://") or candidate.startswith("https://"):
            candidate = candidate.replace("http://", "ws://", 1).replace(
                "https://", "wss://", 1
            )

        parsed = urlsplit(candidate)
        path = parsed.path or ""
        normalized_path = path.rstrip("/")
        if normalized_path in {"", "/ws", "/rtc", "/rtc/ws"}:
            normalized_path = "/rtc/v1/ws"
        elif normalized_path == "/rtc/v1":
            normalized_path = "/rtc/v1/ws"

        return urlunsplit(
            (
                parsed.scheme or "ws",
                parsed.netloc,
                normalized_path or "/rtc/v1/ws",
                parsed.query,
                parsed.fragment,
            )
        )

    def _normalized_internal_api_base(self) -> str:
        """Normalize server callback base for the current media-sfu contract."""
        raw_base = (
            getattr(
                self.database_handler.config,
                "RTC_INTERNAL_API_BASE",
                self._default_internal_api_base(),
            )
            or self._default_internal_api_base()
        )
        trimmed = str(raw_base).strip().rstrip("/")
        if not trimmed:
            return self._default_internal_api_base()

        parsed = urlsplit(trimmed)
        path = parsed.path.rstrip("/")
        if path in {"", "/api/internal", "/api/internal/voice", "/api/internal/v1"}:
            path = "/api/internal/v1/voice"
        return urlunsplit(
            (
                parsed.scheme or "http",
                parsed.netloc,
                path or "/api/internal/v1/voice",
                parsed.query,
                parsed.fragment,
            )
        ).rstrip("/")

    def ice_servers(self) -> list[dict[str, Any]]:
        """The STUN/TURN servers a client should use for a call that does not go through the SFU."""
        return self._build_ice_servers()

    def _build_ice_servers(self) -> list[dict[str, Any]]:
        """Build RTC ICE config returned to clients."""
        cfg = self.database_handler.config

        stun_raw = getattr(cfg, "RTC_STUN_SERVERS", "stun:stun.l.google.com:19302")
        stun_servers = [s.strip() for s in stun_raw.split(",") if s.strip()]

        servers: list[dict[str, Any]] = [{"urls": stun} for stun in stun_servers]

        turn_url = getattr(cfg, "TURN_URL", None)
        turn_username = getattr(cfg, "TURN_USERNAME", None)
        turn_password = getattr(cfg, "TURN_PASSWORD", None)

        if turn_url:
            turn_payload: dict[str, Any] = {"urls": turn_url}
            if turn_username:
                turn_payload["username"] = turn_username
            if turn_password:
                turn_payload["credential"] = turn_password
            servers.append(turn_payload)

        return servers

    def _build_media_quality_payload(self) -> dict[str, Any]:
        """Build instance-authoritative media quality defaults."""
        cfg = self.database_handler.config
        default_profile = (
            str(getattr(cfg, "RTC_DEFAULT_QUALITY_PROFILE", "balanced")).strip().lower()
        )
        if default_profile not in {"low", "balanced", "high"}:
            default_profile = "balanced"

        return {
            "default_profile": default_profile,
            "audio": {
                "sample_rate_hz": int(getattr(cfg, "RTC_AUDIO_SAMPLE_RATE_HZ", 48000)),
                "channels": int(getattr(cfg, "RTC_AUDIO_CHANNELS", 1)),
                "stereo_enabled": bool(getattr(cfg, "RTC_AUDIO_STEREO_ENABLED", False)),
                "dtx_enabled": bool(getattr(cfg, "RTC_AUDIO_DTX_ENABLED", True)),
                "fec_enabled": bool(getattr(cfg, "RTC_AUDIO_FEC_ENABLED", True)),
                "profiles": {
                    "low": {
                        "bitrate_kbps": int(
                            getattr(cfg, "RTC_AUDIO_BITRATE_LOW_KBPS", 24)
                        )
                    },
                    "balanced": {
                        "bitrate_kbps": int(
                            getattr(cfg, "RTC_AUDIO_BITRATE_BALANCED_KBPS", 48)
                        )
                    },
                    "high": {
                        "bitrate_kbps": int(
                            getattr(cfg, "RTC_AUDIO_BITRATE_HIGH_KBPS", 64)
                        )
                    },
                },
            },
            "video": {
                "profiles": {
                    "low": {
                        "bitrate_kbps": int(
                            getattr(cfg, "RTC_VIDEO_BITRATE_LOW_KBPS", 800)
                        ),
                        "width": int(getattr(cfg, "RTC_VIDEO_WIDTH_LOW", 640)),
                        "height": int(getattr(cfg, "RTC_VIDEO_HEIGHT_LOW", 360)),
                        "fps": int(getattr(cfg, "RTC_VIDEO_FPS_LOW", 15)),
                    },
                    "balanced": {
                        "bitrate_kbps": int(
                            getattr(cfg, "RTC_VIDEO_BITRATE_BALANCED_KBPS", 1500)
                        ),
                        "width": int(getattr(cfg, "RTC_VIDEO_WIDTH_BALANCED", 1280)),
                        "height": int(getattr(cfg, "RTC_VIDEO_HEIGHT_BALANCED", 720)),
                        "fps": int(getattr(cfg, "RTC_VIDEO_FPS_BALANCED", 30)),
                    },
                    "high": {
                        "bitrate_kbps": int(
                            getattr(cfg, "RTC_VIDEO_BITRATE_HIGH_KBPS", 2500)
                        ),
                        "width": int(getattr(cfg, "RTC_VIDEO_WIDTH_HIGH", 1920)),
                        "height": int(getattr(cfg, "RTC_VIDEO_HEIGHT_HIGH", 1080)),
                        "fps": int(getattr(cfg, "RTC_VIDEO_FPS_HIGH", 60)),
                    },
                }
            },
        }

    @staticmethod
    def _b64url_encode(data: bytes) -> str:
        """Encode bytes as base64url string without padding."""
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("utf-8")

    @staticmethod
    def _b64url_decode(data: str) -> bytes:
        """Decode base64url string."""
        padding = "=" * (-len(data) % 4)
        return base64.urlsafe_b64decode((data + padding).encode("utf-8"))

    def _sign_join_jwt(self, signing_input: str) -> str:
        """Sign a JWT input using RTC join secret."""
        signature = hmac.new(
            self.join_secret.encode("utf-8"),
            signing_input.encode("utf-8"),
            hashlib.sha256,
        ).digest()
        return self._b64url_encode(signature)

    def _create_join_token(
        self,
        *,
        user_id: str,
        username: str,
        server_id: str,
        channel_id: str,
        session_id: str,
    ) -> tuple[str, dict[str, Any], datetime.datetime]:
        """Create signed one-time join JWT payload and token string."""
        now = datetime.datetime.now(datetime.UTC)
        exp = now + datetime.timedelta(seconds=self.join_token_ttl_seconds)
        jti = secrets.token_hex(12)

        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "sub": str(user_id),
            "username": username,
            "instance_id": self._instance_id(),
            "server_id": str(server_id),
            "channel_id": str(channel_id),
            "session_id": str(session_id),
            # Grant publish rights for both audio and video. The SFU enforces
            # scope per-track when the client actually publishes, so granting
            # `send_video` here doesn't cost anything for audio-only callers —
            # it just unblocks screen share without a second token roundtrip.
            "scope": "recv send_audio send_video",
            "iat": int(now.timestamp()),
            "exp": int(exp.timestamp()),
            "jti": jti,
        }

        header_segment = self._b64url_encode(
            json.dumps(header, separators=(",", ":")).encode("utf-8")
        )
        payload_segment = self._b64url_encode(
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
        )
        signing_input = f"{header_segment}.{payload_segment}"
        signature_segment = self._sign_join_jwt(signing_input)

        return f"{signing_input}.{signature_segment}", payload, exp

    def _decode_join_token(
        self, join_token: str, verify_exp: bool = True
    ) -> dict[str, Any]:
        """Decode and validate a signed join JWT."""
        parts = join_token.split(".")
        if len(parts) != 3:
            raise ValueError("Invalid join token format")

        header_segment, payload_segment, signature_segment = parts
        signing_input = f"{header_segment}.{payload_segment}"
        expected_signature = self._sign_join_jwt(signing_input)

        if not hmac.compare_digest(signature_segment, expected_signature):
            raise ValueError("Invalid join token signature")

        payload = json.loads(self._b64url_decode(payload_segment).decode("utf-8"))

        scope_tokens = set(str(payload.get("scope", "")).split())
        if not scope_tokens.intersection({"recv", "send_audio", "send_video"}):
            raise ValueError("Invalid join token scope")

        if payload.get("instance_id") != self._instance_id():
            raise ValueError("Join token target instance mismatch")

        if verify_exp:
            now_ts = int(datetime.datetime.now(datetime.UTC).timestamp())
            if int(payload.get("exp", 0)) <= now_ts:
                raise ValueError("Join token expired")

        return payload

    def _record_session_event(
        self,
        *,
        db_session,
        session_id: str,
        user_id: str | None,
        event_type: str,
        payload: dict[str, Any] | None = None,
    ) -> None:
        """Persist voice session event row."""
        db_session.add(
            VoiceSessionEvent(
                event_id=str(uuid.uuid4()),
                session_id=str(session_id),
                user_id=str(user_id) if user_id is not None else None,
                event_type=event_type,
                payload_json=json.dumps(payload or {}),
            )
        )

    def _active_session_by_channel(
        self, db_session, channel_id: str
    ) -> VoiceSession | None:
        """Load most recent active session for a channel."""
        stmt = (
            select(VoiceSession)
            .where(
                and_(
                    VoiceSession.channel_id == channel_id,
                    VoiceSession.is_active.is_(True),
                )
            )
            .order_by(desc(VoiceSession.created_at))
            .limit(1)
        )
        return db_session.execute(stmt).scalar_one_or_none()

    def _mark_stale_instances_dead(self, db_session) -> None:
        """Flip any instance whose heartbeat has lapsed to 'dead'."""
        stale_cutoff = datetime.datetime.now(datetime.UTC) - datetime.timedelta(
            seconds=self.instance_heartbeat_stale_seconds
        )
        db_session.execute(
            update(MediaSFUInstance)
            .where(
                and_(
                    MediaSFUInstance.status != "dead",
                    MediaSFUInstance.last_heartbeat_at < stale_cutoff,
                )
            )
            .values(status="dead")
            # Do not let the ORM compare the dates in Python (its "evaluate" strategy). Fetching fresh rows instead
            # (loaded MediaSFUInstance objects get expired, not compared) is enough; nothing here relies on in-memory
            # objects reflecting this update immediately.
            .execution_options(synchronize_session="fetch")
        )

    def _select_sfu_instance(
        self, db_session, *, region_hint: str | None = None
    ) -> MediaSFUInstance | None:
        """Pick the least-loaded active instance, preferring a region match."""
        self._mark_stale_instances_dead(db_session)

        candidates = list(
            db_session.execute(
                select(MediaSFUInstance).where(MediaSFUInstance.status == "active")
            )
            .scalars()
            .all()
        )
        if not candidates:
            return None

        if region_hint:
            regional = [c for c in candidates if c.region == region_hint]
            if regional:
                candidates = regional

        def load_fraction(instance: MediaSFUInstance) -> float:
            if instance.max_total_peers <= 0:
                return float(instance.current_peers)
            return instance.current_peers / instance.max_total_peers

        candidates.sort(key=load_fraction)
        return candidates[0]

    def record_instance_heartbeat(
        self,
        *,
        instance_id: str,
        region: str,
        signaling_url: str,
        internal_api_base: str,
        current_peers: int,
        max_total_peers: int,
    ) -> None:
        """Upsert a media-sfu instance's registry row from its periodic heartbeat."""
        normalized_signaling_url = self._normalize_signaling_url(signaling_url)
        now = datetime.datetime.now(datetime.UTC)

        with self.database_handler.database_session() as db_session:
            row = db_session.get(MediaSFUInstance, instance_id)
            if row is None:
                row = MediaSFUInstance(
                    instance_id=instance_id,
                    region=region or "default",
                    signaling_url=normalized_signaling_url,
                    internal_api_base=internal_api_base,
                    max_total_peers=max_total_peers,
                    current_peers=current_peers,
                    status="active",
                    last_heartbeat_at=now,
                )
                db_session.add(row)
            else:
                row.region = region or row.region
                row.signaling_url = normalized_signaling_url
                row.internal_api_base = internal_api_base
                row.max_total_peers = max_total_peers
                row.current_peers = current_peers
                row.status = "active"
                row.last_heartbeat_at = now
            db_session.commit()

    def create_or_join_session(
        self,
        *,
        user_id: str,
        channel_id: str,
        quality_profile: str | None = None,
        region_hint: str | None = None,
    ) -> dict[str, Any]:
        """Create or join active voice session for a channel and issue one-time join token.

        The channel's own sound quality, when it has one, wins over the caller's. Raises ``ApiError``
        (``channels.call_full``) when the channel's people limit is reached.
        """
        channel = self.database_handler.get_channel_data(channel_id=channel_id)
        if channel is None:
            raise ValueError("Channel not found")

        if channel.channel_type not in {"voice", "mixed"}:
            raise ValueError("Channel does not support voice sessions")

        return self._create_or_join_session_core(
            user_id=user_id,
            scope_id=channel_id,
            quality_profile=channel.audio_quality or quality_profile,
            region_hint=region_hint,
            backend="sfu",
            user_limit=int(channel.user_limit or 0),
            fixed_quality=bool(channel.audio_quality),
        )

    def create_or_join_dm_fallback_session(
        self,
        *,
        user_id: str,
        call_id: str,
        quality_profile: str = "balanced",
        region_hint: str | None = None,
    ) -> dict[str, Any]:
        """Create or join the SFU fallback session for a 1:1 DM call.

        Used when `DmCallManager`'s direct P2P path didn't connect in time.
        `call_id` is never a real channel — it's a `DmCallManager`-issued id
        shared by exactly the two call participants — so this skips the
        `Channel` lookup/type-check `create_or_join_session` does and reuses
        everything else (instance selection, join tokens, ICE servers).
        """
        return self._create_or_join_session_core(
            user_id=user_id,
            scope_id=call_id,
            quality_profile=quality_profile,
            region_hint=region_hint,
            backend="sfu_dm_fallback",
        )

    @staticmethod
    def _require_room(db_session, session_id: str, user_limit: int) -> None:
        """Refuse a newcomer when the call is full. Someone already in it may always reconnect."""
        # Newcomers take the session row in turn, so two of them cannot share the last place.
        db_session.execute(
            select(VoiceSession.session_id)
            .where(VoiceSession.session_id == session_id)
            .with_for_update()
        )
        inside = db_session.execute(
            select(func.count(VoiceSessionParticipant.id)).where(
                and_(
                    VoiceSessionParticipant.session_id == session_id,
                    VoiceSessionParticipant.is_connected.is_(True),
                )
            )
        ).scalar()
        if int(inside or 0) >= user_limit:
            raise ApiError(
                ErrorCode.CHANNELS_CALL_FULL,
                user_message=f"This call is full. It holds {user_limit} {'person' if user_limit == 1 else 'people'}.",
                details={"user_limit": user_limit},
            )

    def _signaling_target(
        self, db_session, region_hint: str | None
    ) -> tuple[str, str | None]:
        """Where a call should be: the signaling address and, if one was picked, the SFU instance."""
        instance = self._select_sfu_instance(db_session, region_hint=region_hint)
        if instance is None:
            return self.signaling_url, None
        return instance.signaling_url, instance.instance_id

    def _new_session(
        self,
        db_session,
        *,
        channel_id: str,
        server_id: str,
        backend: str,
        profile: str,
        user_id: str,
        region_hint: str | None,
    ) -> VoiceSession:
        signaling_url, instance_id = self._signaling_target(db_session, region_hint)
        session_row = VoiceSession(
            session_id=str(uuid.uuid4()),
            channel_id=channel_id,
            server_id=server_id,
            backend=backend,
            quality_profile=profile,
            signaling_url=signaling_url,
            sfu_instance_id=instance_id,
            is_active=True,
            created_by=user_id,
        )
        db_session.add(session_row)
        db_session.flush()
        return session_row

    def _keep_reachable(
        self, db_session, session_row: VoiceSession, region_hint: str | None
    ) -> None:
        """Move a running call off an SFU instance that has gone dark (dead or draining)."""
        instance_id = session_row.sfu_instance_id
        if instance_id is not None:
            instance = db_session.get(MediaSFUInstance, instance_id)
            if instance is None or instance.status != "active":
                signaling_url, new_id = self._signaling_target(db_session, region_hint)
                session_row.signaling_url = self._normalize_signaling_url(signaling_url)
                session_row.sfu_instance_id = new_id
                return
        session_row.signaling_url = self._normalize_signaling_url(
            session_row.signaling_url or self.signaling_url
        )

    def _find_participant(
        self, db_session, session_id: str, user_id: str
    ) -> VoiceSessionParticipant | None:
        return db_session.execute(
            select(VoiceSessionParticipant).where(
                and_(
                    VoiceSessionParticipant.session_id == session_id,
                    VoiceSessionParticipant.user_id == user_id,
                )
            )
        ).scalar_one_or_none()

    def _connect_participant(
        self,
        db_session,
        participant: VoiceSessionParticipant | None,
        session_id: str,
        user_id: str,
        username: str,
    ) -> None:
        if participant is None:
            db_session.add(
                VoiceSessionParticipant(
                    session_id=session_id,
                    user_id=user_id,
                    username=username,
                    is_connected=True,
                    is_muted=False,
                    is_deafened=False,
                    is_speaking=False,
                    joined_at=datetime.datetime.now(datetime.UTC),
                    disconnected_at=None,
                )
            )
            return
        participant.username = username
        participant.is_connected = True
        participant.disconnected_at = None

    def _issue_join_token(
        self,
        db_session,
        *,
        user_id: str,
        username: str,
        server_id: str,
        channel_id: str,
        session_id: str,
    ) -> tuple[str, datetime.datetime]:
        """A one-time token for the SFU. Only its hash is stored."""
        token, payload, expires_at = self._create_join_token(
            user_id=user_id,
            username=username,
            server_id=server_id,
            channel_id=channel_id,
            session_id=session_id,
        )
        db_session.add(
            VoiceJoinToken(
                token_id=payload["jti"],
                session_id=session_id,
                user_id=user_id,
                token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
                expires_at=expires_at,
            )
        )
        return token, expires_at

    def _create_or_join_session_core(
        self,
        *,
        user_id: str,
        scope_id: str,
        quality_profile: str | None,
        region_hint: str | None,
        backend: str,
        user_limit: int = 0,
        fixed_quality: bool = False,
    ) -> dict[str, Any]:
        """Shared session create-or-join body for both channel voice and DM fallback.

        `scope_id` is stored as `VoiceSession.channel_id` either way — for the
        DM fallback path it's a `DmCallManager` call id rather than a real
        channel, which is fine since that column is just an indexed string
        key, not FK'd to `Channels`.
        """
        channel_id = scope_id
        media_quality = self._build_media_quality_payload()
        default_profile = media_quality["default_profile"]
        profile = (
            quality_profile
            if quality_profile in {"low", "balanced", "high"}
            else default_profile
        )

        user = self.database_handler.get_user(user_id=user_id)
        username = user.username if user is not None else str(user_id)

        try:
            server_id = self.database_handler.get_server_id()
        except Exception:
            server_id = "unknown"

        with self.database_handler.database_session() as db_session:
            # One at a time per channel, across workers: two people joining an empty channel together must end up
            # in the same call, so the second waits here and then finds the first one's session.
            if db_session.get_bind().dialect.name == "postgresql":
                db_session.execute(
                    text("SELECT pg_advisory_xact_lock(:k, hashtext(:channel))"),
                    {"k": _JOIN_LOCK_KEY, "channel": str(channel_id)},
                )
            session_row = self._active_session_by_channel(db_session, channel_id)
            if session_row is None:
                session_row = self._new_session(
                    db_session,
                    channel_id=channel_id,
                    server_id=str(server_id),
                    backend=backend,
                    profile=profile,
                    user_id=str(user_id),
                    region_hint=region_hint,
                )
            else:
                self._keep_reachable(db_session, session_row, region_hint)

            participant = self._find_participant(
                db_session, session_row.session_id, str(user_id)
            )

            if fixed_quality:
                # The setting may have changed since the call began; it applies to whoever joins from now on.
                session_row.quality_profile = profile

            if user_limit > 0 and not (participant and participant.is_connected):
                self._require_room(db_session, session_row.session_id, user_limit)

            self._connect_participant(
                db_session, participant, session_row.session_id, str(user_id), username
            )

            self._record_session_event(
                db_session=db_session,
                session_id=session_row.session_id,
                user_id=str(user_id),
                event_type="participant_join_requested",
                payload={"channel_id": channel_id, "quality_profile": profile},
            )

            join_token, token_exp = self._issue_join_token(
                db_session,
                user_id=str(user_id),
                username=username,
                server_id=str(server_id),
                channel_id=channel_id,
                session_id=session_row.session_id,
            )

            connected_count_stmt = select(func.count(VoiceSessionParticipant.id)).where(
                and_(
                    VoiceSessionParticipant.session_id == session_row.session_id,
                    VoiceSessionParticipant.is_connected.is_(True),
                )
            )
            participant_count = int(
                db_session.execute(connected_count_stmt).scalar() or 0
            )

            db_session.commit()

        return {
            "session_id": session_row.session_id,
            "channel_id": channel_id,
            "join_token": join_token,
            "signaling_url": self._normalize_signaling_url(session_row.signaling_url),
            "ice_servers": self._build_ice_servers(),
            "expires_at": token_exp.isoformat(),
            "participant_count": participant_count,
            "quality_profile": session_row.quality_profile,
            "media_quality": media_quality,
            "backend": backend,
        }

    # ── who may still be in a room ────────────────────────────

    def _removal_reason(self, user_id: str, session_row: VoiceSession) -> str | None:
        """Why this person may no longer be in this voice session, or None if they may."""
        if self.database_handler.get_user(user_id=user_id) is None:
            return "removed"
        refused = self.user_manager.membership_error(user_id)
        if refused:
            return str(refused)
        if self.user_manager.is_banned(user_id):
            return "banned"
        # A direct-message call has no channel: its two people are fixed.
        if session_row.backend == "sfu_dm_fallback":
            return None
        person = Principal(
            id=user_id,
            kind="user",
            privileges=frozenset(
                self.user_manager.get_user_privileges(user_id=user_id)
            ),
            owner_user_id=user_id,
            auth_context="user_session",
        )
        if not self.authorizer.can_read_channel(person, session_row.channel_id):
            return "no_channel_access"
        return None

    def participants_to_remove(self, participants: list[tuple[str, str]]) -> list[dict]:
        """Of the ``(session_id, user_id)`` pairs a media server holds, those it has to drop; marked as left.

        The media server asks this every few seconds, which is how a kick, a ban, a blocked home server or lost
        channel access reaches a room that is already open.
        """
        remove = []
        for session_id, user_id in participants:
            with self.database_handler.database_session() as db_session:
                session_row = db_session.get(VoiceSession, session_id)
            if session_row is None:
                continue
            reason = self._removal_reason(user_id, session_row)
            if reason is None:
                continue
            self._mark_left(user_id, session_id)
            remove.append(
                {"session_id": session_id, "user_id": user_id, "reason": reason}
            )
        return remove

    def _mark_left(self, user_id: str, session_id: str) -> None:
        try:
            self.leave_session(user_id=user_id, session_id=session_id)
        except ValueError:  # never recorded as taking part
            pass

    def consume_join_token(self, join_token: str) -> dict[str, Any]:
        """Validate and consume one-time join token (replay-protected)."""
        payload = self._decode_join_token(join_token=join_token, verify_exp=True)
        token_hash = hashlib.sha256(join_token.encode("utf-8")).hexdigest()
        now = datetime.datetime.now(datetime.UTC)

        with self.database_handler.database_session() as db_session:
            token_stmt = select(VoiceJoinToken).where(
                and_(
                    VoiceJoinToken.token_id == str(payload.get("jti")),
                    VoiceJoinToken.token_hash == token_hash,
                    VoiceJoinToken.consumed_at.is_(None),
                    VoiceJoinToken.expires_at > now,
                )
            )
            token_row = db_session.execute(token_stmt).scalar_one_or_none()
            if token_row is None:
                raise ValueError("Join token already used, unknown, or expired")

            token_row.consumed_at = now

            session_stmt = select(VoiceSession).where(
                VoiceSession.session_id == str(payload.get("session_id"))
            )
            session_row = db_session.execute(session_stmt).scalar_one_or_none()
            if session_row is None or not session_row.is_active:
                raise ValueError("Voice session is not active")

            # A token handed out just before a kick or a block must not get them in.
            refused = self._removal_reason(str(payload.get("sub")), session_row)

            self._record_session_event(
                db_session=db_session,
                session_id=str(payload.get("session_id")),
                user_id=str(payload.get("sub")),
                event_type="join_token_consumed",
                payload={"jti": str(payload.get("jti"))},
            )

            db_session.commit()

        if refused:
            self._mark_left(str(payload.get("sub")), str(payload.get("session_id")))
            raise ValueError("You may no longer join this call")

        return payload

    def get_session_status(self, session_id: str) -> dict[str, Any] | None:
        """Return voice session status payload for API responses."""
        with self.database_handler.database_session() as db_session:
            session_stmt = select(VoiceSession).where(
                VoiceSession.session_id == session_id
            )
            session_row = db_session.execute(session_stmt).scalar_one_or_none()
            if session_row is None:
                return None

            participants_stmt = (
                select(VoiceSessionParticipant)
                .where(VoiceSessionParticipant.session_id == session_id)
                .order_by(VoiceSessionParticipant.joined_at.asc())
            )
            participant_rows = list(db_session.execute(participants_stmt).scalars())

            participants = [
                {
                    "user_id": row.user_id,
                    "username": row.username,
                    "is_connected": row.is_connected,
                    "is_muted": row.is_muted,
                    "is_deafened": row.is_deafened,
                    "is_speaking": row.is_speaking,
                    "joined_at": row.joined_at.isoformat() if row.joined_at else None,
                    # connected_at is the canonical field expected by the frontend transport layer
                    "connected_at": (
                        row.joined_at.isoformat() if row.joined_at else None
                    ),
                    "disconnected_at": (
                        row.disconnected_at.isoformat() if row.disconnected_at else None
                    ),
                }
                for row in participant_rows
            ]

            participant_count = sum(1 for row in participant_rows if row.is_connected)
            signaling_url = self._normalize_signaling_url(session_row.signaling_url)

            return {
                "session_id": session_row.session_id,
                "channel_id": session_row.channel_id,
                "is_active": session_row.is_active,
                # A session ends when its last participant leaves and the next join starts a new one, so this is
                # when the channel became busy; clients show it as a shared "in call for" timer.
                "started_at": self._utc_iso(session_row.created_at),
                "quality_profile": session_row.quality_profile,
                "backend": session_row.backend,
                "signaling_url": signaling_url,
                "participants": participants,
                "participant_count": participant_count,
            }

    @staticmethod
    def _utc_iso(value: datetime.datetime | None) -> str | None:
        """ISO time that always says it is UTC: a client would read one without a zone as local time."""
        if value is None:
            return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=datetime.UTC)
        return value.isoformat()

    def get_active_session_for_channel(self, channel_id: str) -> dict[str, Any] | None:
        """Return active session status by channel id."""
        with self.database_handler.database_session() as db_session:
            session_row = self._active_session_by_channel(db_session, channel_id)
            if session_row is None:
                return None
            return self.get_session_status(session_id=session_row.session_id)

    def leave_session(self, *, user_id: str, session_id: str) -> dict[str, Any]:
        """Mark participant disconnected and auto-end empty sessions."""
        now = datetime.datetime.now(datetime.UTC)

        with self.database_handler.database_session() as db_session:
            session_stmt = select(VoiceSession).where(
                VoiceSession.session_id == session_id
            )
            session_row = db_session.execute(session_stmt).scalar_one_or_none()
            if session_row is None:
                raise ValueError("Voice session not found")

            participant_stmt = select(VoiceSessionParticipant).where(
                and_(
                    VoiceSessionParticipant.session_id == session_id,
                    VoiceSessionParticipant.user_id == str(user_id),
                )
            )
            participant = db_session.execute(participant_stmt).scalar_one_or_none()
            if participant is None:
                raise ValueError("User is not in this voice session")

            participant.is_connected = False
            participant.is_speaking = False
            participant.disconnected_at = now

            self._record_session_event(
                db_session=db_session,
                session_id=session_id,
                user_id=str(user_id),
                event_type="participant_left",
                payload={},
            )

            connected_count_stmt = select(func.count(VoiceSessionParticipant.id)).where(
                and_(
                    VoiceSessionParticipant.session_id == session_id,
                    VoiceSessionParticipant.is_connected.is_(True),
                )
            )
            connected_count = int(
                db_session.execute(connected_count_stmt).scalar() or 0
            )

            session_ended = False
            if connected_count == 0 and session_row.is_active:
                session_row.is_active = False
                session_row.ended_at = now
                session_ended = True
                self._record_session_event(
                    db_session=db_session,
                    session_id=session_id,
                    user_id=None,
                    event_type="session_ended",
                    payload={"reason": "empty"},
                )

            db_session.commit()

            return {
                "session_id": session_id,
                "channel_id": session_row.channel_id,
                "participant_count": connected_count,
                "session_ended": session_ended,
            }

    def leave_session_by_channel(
        self, *, user_id: str, channel_id: str
    ) -> dict[str, Any]:
        """Leave current active session in a given channel."""
        active = self.get_active_session_for_channel(channel_id=channel_id)
        if active is None:
            raise ValueError("No active voice session for this channel")
        return self.leave_session(user_id=user_id, session_id=active["session_id"])

    def leave_all_active_sessions_for_user(
        self, *, user_id: str
    ) -> list[dict[str, Any]]:
        """Leave all active voice sessions the user is currently connected to."""
        from loguru import logger as _logger

        with self.database_handler.database_session() as db_session:
            stmt = select(VoiceSessionParticipant.session_id).where(
                and_(
                    VoiceSessionParticipant.user_id == str(user_id),
                    VoiceSessionParticipant.is_connected.is_(True),
                )
            )
            rows = db_session.execute(stmt).fetchall()
            session_ids = [row[0] for row in rows]

        results = []
        for session_id in session_ids:
            try:
                result = self.leave_session(user_id=user_id, session_id=session_id)
                results.append(result)
            except Exception as exc:
                _logger.warning(
                    f"Failed to leave voice session {session_id} for user {user_id}: {exc}"
                )
        return results

    def apply_action(
        self,
        *,
        user_id: str,
        session_id: str,
        action: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Apply participant-side voice state changes."""
        payload = payload or {}

        allowed_actions = {
            "mute_self",
            "deafen_self",
            "set_input_device",
            "set_output_device",
        }
        if action not in allowed_actions:
            raise ValueError(f"Unsupported voice action: {action}")

        with self.database_handler.database_session() as db_session:
            participant_stmt = select(VoiceSessionParticipant).where(
                and_(
                    VoiceSessionParticipant.session_id == session_id,
                    VoiceSessionParticipant.user_id == str(user_id),
                )
            )
            participant = db_session.execute(participant_stmt).scalar_one_or_none()
            if participant is None:
                raise ValueError("User is not a participant in this session")

            if action == "mute_self":
                participant.is_muted = bool(payload.get("value", True))
                if participant.is_muted:
                    participant.is_speaking = False
            elif action == "deafen_self":
                participant.is_deafened = bool(payload.get("value", True))

            self._record_session_event(
                db_session=db_session,
                session_id=session_id,
                user_id=str(user_id),
                event_type=f"participant_action:{action}",
                payload=payload,
            )

            db_session.commit()

            return {
                "session_id": session_id,
                "user_id": str(user_id),
                "action": action,
                "is_muted": participant.is_muted,
                "is_deafened": participant.is_deafened,
                "is_speaking": participant.is_speaking,
            }

    def process_internal_event(
        self, event_type: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """Apply state updates emitted by SFU runtime."""
        session_id = str(payload.get("session_id", ""))
        user_id = str(payload.get("user_id", "")) if payload.get("user_id") else None

        if not session_id:
            raise ValueError("Missing session_id in internal event payload")

        now = datetime.datetime.now(datetime.UTC)

        with self.database_handler.database_session() as db_session:
            session_stmt = select(VoiceSession).where(
                VoiceSession.session_id == session_id
            )
            session_row = db_session.execute(session_stmt).scalar_one_or_none()
            if session_row is None:
                raise ValueError("Voice session not found")

            if event_type == "participant_joined" and user_id:
                participant_stmt = select(VoiceSessionParticipant).where(
                    and_(
                        VoiceSessionParticipant.session_id == session_id,
                        VoiceSessionParticipant.user_id == user_id,
                    )
                )
                participant = db_session.execute(participant_stmt).scalar_one_or_none()
                if participant is None:
                    participant = VoiceSessionParticipant(
                        session_id=session_id,
                        user_id=user_id,
                        username=str(payload.get("username") or user_id),
                        is_connected=True,
                        joined_at=now,
                    )
                    db_session.add(participant)
                else:
                    participant.username = str(
                        payload.get("username") or participant.username or user_id
                    )
                    participant.is_connected = True
                    participant.disconnected_at = None
                if "is_muted" in payload:
                    participant.is_muted = bool(payload.get("is_muted"))
                if "is_deafened" in payload:
                    participant.is_deafened = bool(payload.get("is_deafened"))
                if "is_speaking" in payload:
                    participant.is_speaking = bool(payload.get("is_speaking"))

            elif event_type == "participant_left" and user_id:
                participant_stmt = select(VoiceSessionParticipant).where(
                    and_(
                        VoiceSessionParticipant.session_id == session_id,
                        VoiceSessionParticipant.user_id == user_id,
                    )
                )
                participant = db_session.execute(participant_stmt).scalar_one_or_none()
                if participant is not None:
                    participant.username = str(
                        payload.get("username") or participant.username or user_id
                    )
                    participant.is_connected = False
                    participant.is_speaking = False
                    participant.disconnected_at = now

            elif event_type == "state_changed" and user_id:
                participant_stmt = select(VoiceSessionParticipant).where(
                    and_(
                        VoiceSessionParticipant.session_id == session_id,
                        VoiceSessionParticipant.user_id == user_id,
                    )
                )
                participant = db_session.execute(participant_stmt).scalar_one_or_none()
                if participant is not None:
                    if "is_muted" in payload:
                        participant.is_muted = bool(payload.get("is_muted"))
                    if "is_deafened" in payload:
                        participant.is_deafened = bool(payload.get("is_deafened"))
                    if "is_speaking" in payload:
                        participant.is_speaking = bool(payload.get("is_speaking"))

            elif event_type == "session_ended":
                session_row.is_active = False
                session_row.ended_at = now

                participants_stmt = select(VoiceSessionParticipant).where(
                    VoiceSessionParticipant.session_id == session_id
                )
                participants = list(db_session.execute(participants_stmt).scalars())
                for participant in participants:
                    participant.is_connected = False
                    participant.is_speaking = False
                    if participant.disconnected_at is None:
                        participant.disconnected_at = now

            self._record_session_event(
                db_session=db_session,
                session_id=session_id,
                user_id=user_id,
                event_type=f"internal:{event_type}",
                payload=payload,
            )

            connected_count_stmt = select(func.count(VoiceSessionParticipant.id)).where(
                and_(
                    VoiceSessionParticipant.session_id == session_id,
                    VoiceSessionParticipant.is_connected.is_(True),
                )
            )
            participant_count = int(
                db_session.execute(connected_count_stmt).scalar() or 0
            )

            db_session.commit()

            return {
                "session_id": session_id,
                "channel_id": session_row.channel_id,
                "event_type": event_type,
                "user_id": user_id,
                "participant_count": participant_count,
                "session_ended": event_type == "session_ended"
                or not session_row.is_active,
                "payload": payload,
            }

    def verify_internal_signature(
        self, body: bytes, signature_header: str | None
    ) -> bool:
        """Validate HMAC signature for internal SFU->API callbacks."""
        if not signature_header:
            return False

        incoming = signature_header.strip()
        if incoming.startswith("sha256="):
            incoming = incoming.split("=", 1)[1]

        expected = hmac.new(
            self.internal_secret.encode("utf-8"), body, hashlib.sha256
        ).hexdigest()

        return hmac.compare_digest(incoming, expected)

    def _purge_stale_bootstrap_nonces(self, now_ts: int) -> None:
        """Drop stale nonce entries from in-memory replay cache."""
        stale_cutoff = now_ts - self.bootstrap_signature_ttl_seconds
        stale = [
            nonce
            for nonce, seen_ts in self._bootstrap_seen_nonces.items()
            if seen_ts <= stale_cutoff
        ]
        for nonce in stale:
            del self._bootstrap_seen_nonces[nonce]

    def verify_bootstrap_signature(
        self,
        *,
        body: bytes,
        signature_header: str | None,
        timestamp_header: str | None,
        nonce_header: str | None,
    ) -> bool:
        """
        Validate signed bootstrap config requests from SFU.
        """
        if not signature_header or not timestamp_header or not nonce_header:
            return False

        try:
            timestamp = int(timestamp_header)
        except ValueError:
            return False

        now_ts = int(datetime.datetime.now(datetime.UTC).timestamp())
        if abs(now_ts - timestamp) > self.bootstrap_signature_ttl_seconds:
            return False

        nonce = nonce_header.strip()
        if not nonce:
            return False

        incoming = signature_header.strip()
        if incoming.startswith("sha256="):
            incoming = incoming.split("=", 1)[1]

        signed_payload = f"{timestamp}.{nonce}.".encode() + body
        expected = hmac.new(
            self.bootstrap_secret.encode("utf-8"),
            signed_payload,
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(incoming, expected):
            return False

        with self._bootstrap_nonce_lock:
            self._purge_stale_bootstrap_nonces(now_ts=now_ts)
            if nonce in self._bootstrap_seen_nonces:
                return False
            self._bootstrap_seen_nonces[nonce] = timestamp

        return True

    def build_sfu_bootstrap_config(self) -> dict[str, Any]:
        """
        Build server-authoritative SFU runtime configuration payload.
        """
        cfg = self.database_handler.config
        return {
            "internal_api_base": self._normalized_internal_api_base(),
            "internal_secret": self.internal_secret,
            "max_total_peers": int(getattr(cfg, "RTC_MAX_TOTAL_PEERS", 1000)),
            "max_room_peers": int(getattr(cfg, "RTC_MAX_ROOM_PEERS", 100)),
            "room_end_grace_seconds": int(
                getattr(cfg, "RTC_ROOM_END_GRACE_SECONDS", 15)
            ),
            "internal_event_workers": int(
                getattr(cfg, "RTC_INTERNAL_EVENT_WORKERS", 4)
            ),
            "internal_event_queue_size": int(
                getattr(cfg, "RTC_INTERNAL_EVENT_QUEUE_SIZE", 8192)
            ),
            "internal_http_timeout_seconds": int(
                getattr(cfg, "RTC_INTERNAL_HTTP_TIMEOUT_SECONDS", 5)
            ),
            "ws_write_timeout_seconds": int(
                getattr(cfg, "RTC_WS_WRITE_TIMEOUT_SECONDS", 4)
            ),
            "ws_ping_interval_seconds": int(
                getattr(cfg, "RTC_WS_PING_INTERVAL_SECONDS", 20)
            ),
            "ws_pong_wait_seconds": int(getattr(cfg, "RTC_WS_PONG_WAIT_SECONDS", 45)),
            "ws_read_limit_bytes": int(
                getattr(cfg, "RTC_WS_READ_LIMIT_BYTES", 1_048_576)
            ),
            "udp_port_min": int(getattr(cfg, "RTC_UDP_PORT_MIN", 50000)),
            "udp_port_max": int(getattr(cfg, "RTC_UDP_PORT_MAX", 51999)),
            "ice_servers": self._build_ice_servers(),
            "media_quality": self._build_media_quality_payload(),
        }
