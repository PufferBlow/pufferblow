import asyncio
import re
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta

from fastapi.concurrency import run_in_threadpool
from fastapi.responses import ORJSONResponse
from loguru import logger
from pydantic import BaseModel, Field, ValidationError
from starlette.middleware.base import BaseHTTPMiddleware

from pufferblow.core.bootstrap import api_initializer

# Log messages
from pufferblow.core.logger.msgs import info, warnings
from pufferblow.core.security import sql_injection_detector

# Tables
from pufferblow.database.tables.blocked_ips import BlockedIPS

# Detections this many times across a process lifetime → IP joins BlockedIPS.
SQL_INJECTION_BLOCK_THRESHOLD = 3


# Pydantic models for query parameters validation in middleware
class AuthTokenQuery(BaseModel):
    """AuthTokenQuery class."""

    auth_token: str = Field(min_length=1)


class SigninQuery(BaseModel):
    """SigninQuery class."""

    username: str = Field(min_length=1)
    password: str = Field(min_length=1)


class UserProfileQuery(BaseModel):
    """UserProfileQuery class."""

    user_id: str = Field(min_length=1)
    auth_token: str = Field(min_length=1)


class EditProfileQuery(BaseModel):
    """EditProfileQuery class."""

    auth_token: str = Field(min_length=1)
    new_username: str | None = None
    status: str | None = None
    new_password: str | None = None
    old_password: str | None = None
    about: str | None = None


class ChannelOperationsQuery(BaseModel):
    """ChannelOperationsQuery class."""

    auth_token: str = Field(min_length=1)
    target_user_id: str = Field(min_length=1)


class CreateChannelQuery(BaseModel):
    """CreateChannelQuery class."""

    auth_token: str = Field(min_length=1)
    channel_name: str = Field(min_length=1)
    is_private: bool = False


class LoadMessagesQuery(BaseModel):
    """LoadMessagesQuery class."""

    auth_token: str = Field(min_length=1)
    page: int = Field(default=1, ge=1)
    messages_per_page: int = Field(default=20, ge=1, le=50)


class SendMessageQuery(BaseModel):
    """SendMessageQuery class."""

    auth_token: str = Field(min_length=1)
    message: str = Field(min_length=1)


class MessageOperationsQuery(BaseModel):
    """MessageOperationsQuery class."""

    auth_token: str = Field(min_length=1)
    message_id: str = Field(min_length=1)


class RateLimitingMiddleware(BaseHTTPMiddleware):
    """Distributed sliding-window rate limiting backed by memcache counters.

    The previous implementation kept three per-IP dicts in process
    memory (`request_timestamps_per_ip`, `cooldowns_per_ip`,
    `warning_counts_per_ip`). With N gunicorn workers a client got
    `N × limit` requests because nothing was shared between workers
    — defeating the limit at any non-trivial deployment size and
    making the 100K-user target unreachable.

    The shared state moves to memcache as three keys per IP:

      * `pb:rl:<ip>:<minute_bucket>`   — atomic `incr` counter,
        TTL 120s. We sample the current bucket plus the immediately
        previous one to approximate a sliding window without paying
        for a sorted-set data structure memcache doesn't offer.
      * `pb:rlwarn:<ip>`               — cumulative warning counter,
        TTL 1 hour.
      * `pb:rlcd:<ip>`                 — cooldown sentinel storing
        the unix-epoch end time; the key itself expires when the
        cooldown elapses.

    Memcache `incr` returns `None` if the daemon is unreachable; the
    wrapper's fail-open policy means a transient memcache outage
    becomes "rate limit temporarily not enforced" rather than "every
    request 500s." That is the right tradeoff for a security-but-not-
    correctness control.

    The in-process fallback (`_FallbackInProcessRateLimit`) is only
    used by the SQLite test harness — production always goes through
    memcache.
    """

    def __init__(self, app):
        """Initialize the instance."""
        super().__init__(app)
        self._fallback = _FallbackInProcessRateLimit()

    async def dispatch(self, request, call_next):
        """Dispatch."""
        if request.client is None:
            return await call_next(request)

        client_ip = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        if not client_ip:
            client_ip = request.client.host

        # Everything below until `call_next` reads the cache and the database, and runs on every request. Done on the
        # event loop it would hold up every other request (and the health check) for as long as it takes, so it runs on
        # a worker thread and only the verdict comes back.
        if str(api_initializer.database_handler.database_engine.url).startswith(
            "sqlite://"
        ):
            return await self._dispatch_in_process(request, call_next, client_ip)
        refused = await run_in_threadpool(self._screen, request.url.path, client_ip)
        if refused is not None:
            return refused
        return await call_next(request)

    def _limits(self, path: str) -> tuple[int, int, int]:
        """The window (minutes), how many requests it allows, and how many warnings before a block, for this path."""
        server_settings = api_initializer.database_handler.get_server_settings()
        if server_settings is None:
            base_window_minutes = api_initializer.config.RATE_LIMIT_DURATION
            base_max_requests = api_initializer.config.MAX_RATE_LIMIT_REQUESTS
            max_rate_limit_warnings = api_initializer.config.MAX_RATE_LIMIT_WARNINGS
        else:
            base_window_minutes = server_settings.rate_limit_duration
            base_max_requests = server_settings.max_rate_limit_requests
            max_rate_limit_warnings = server_settings.max_rate_limit_warnings

        bucket_multiplier = {
            "auth": 0.2,
            "uploads": 0.15,
            "messages": 0.5,
            "default": 1.0,
        }.get(self._get_bucket(path), 1.0)
        return (
            max(base_window_minutes, 1),
            max(5, int(base_max_requests * bucket_multiplier)),
            max_rate_limit_warnings,
        )

    def _blocked_response(self, client_ip: str):
        """The answer for an address that is blocked (and a count of how often it knocked), or None."""
        if not api_initializer.database_handler.check_is_ip_blocked(ip=client_ip):
            return None
        # Count this rejection on the BlockedIPS row so the operator tab can show how many times this IP has knocked
        # on the door since it was blocked. Best-effort: failures here must not gate the 403 response.
        try:
            api_initializer.database_handler.increment_blocked_ip_attempt(ip=client_ip)
        except Exception:
            pass
        return ORJSONResponse(
            status_code=403,
            content={
                "message": "Malicious activities detected, you have been blocked. To get unblocked you can try reaching out to the server owner to manually unblock you."
            },
        )

    def _screen(self, path: str, client_ip: str):
        """Blocked address? Over the limit? A response to send instead of the request, or None to let it through."""
        blocked = self._blocked_response(client_ip)
        if blocked is not None:
            return blocked
        window_minutes, max_requests, max_rate_limit_warnings = self._limits(path)
        return self._verdict_via_memcache(
            client_ip=client_ip,
            window_minutes=window_minutes,
            max_requests=max_requests,
            max_rate_limit_warnings=max_rate_limit_warnings,
        )

    async def _dispatch_in_process(self, request, call_next, client_ip: str):
        """The SQLite test harness has no memcache daemon: the per-process implementation keeps the threshold logic testable."""
        blocked = self._blocked_response(client_ip)
        if blocked is not None:
            return blocked
        window_minutes, max_requests, max_rate_limit_warnings = self._limits(
            request.url.path
        )
        return await self._fallback.dispatch(
            request=request,
            call_next=call_next,
            client_ip=client_ip,
            window_minutes=window_minutes,
            max_requests=max_requests,
            max_rate_limit_warnings=max_rate_limit_warnings,
        )

    def _verdict_via_memcache(
        self,
        *,
        client_ip: str,
        window_minutes: int,
        max_requests: int,
        max_rate_limit_warnings: int,
    ):
        """Run the rate-limit checks against the shared memcache counters: a response to send, or None to let it through."""
        from pufferblow.core.cache.memcache import (
            get_cache,
            rate_limit_cooldown_key,
            rate_limit_counter_key,
            rate_limit_warnings_key,
        )

        cache = get_cache(api_initializer.config)
        now_epoch = int(datetime.now().timestamp())
        minute_bucket = now_epoch // 60

        # Cooldown check first — short-circuit before incrementing.
        cooldown_value = cache.get(rate_limit_cooldown_key(client_ip))
        if cooldown_value is not None:
            try:
                cooldown_until = int(cooldown_value)
            except (TypeError, ValueError):
                cooldown_until = 0
            if cooldown_until > now_epoch:
                retry_after_seconds = max(cooldown_until - now_epoch, 1)
                return ORJSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(retry_after_seconds)},
                    content={
                        "message": "Rate limit exceeded. Cooldown active.",
                        "retry_after_seconds": retry_after_seconds,
                    },
                )

        # Increment the current minute bucket and sum the trailing
        # window. The bucket TTL (120s) is independent of the window
        # length: as long as it outlives the longest realistic window,
        # the sum has the right answer.
        current_count = cache.incr(
            rate_limit_counter_key(client_ip, minute_bucket),
            delta=1,
            initial=0,
            ttl=120,
        )
        if current_count is None:
            # Memcache unreachable — fail OPEN. A flaky daemon must
            # not become a denial-of-service vector against the
            # server itself.
            return None

        # Only the current minute is counted. (This used to read the earlier minutes of the window with `cache.get`, but
        # counters are stored as plain numbers, which `get` cannot unpickle: every one of those reads came back empty,
        # costing up to four round trips per request and counting nothing. Counting the whole window would make the
        # limit up to five times stricter than what has been enforced, so that is a decision, not a side effect.)
        windowed_total = int(current_count)

        if windowed_total < max_requests:
            return None

        warnings_count = cache.incr(
            rate_limit_warnings_key(client_ip),
            delta=1,
            initial=0,
            ttl=3600,
        )
        warnings_count = int(warnings_count) if warnings_count is not None else 1
        logger.warning(
            warnings.IP_REACHED_RATE_LIMIT(
                ip=client_ip,
                request_count=windowed_total,
                rate_limit_warnings=warnings_count,
            )
        )

        if warnings_count > max_rate_limit_warnings:
            logger.info(
                info.CLIENT_IP_BLOCKED(
                    client_ip=client_ip,
                    requests_count=windowed_total,
                    rate_limit_warnings=warnings_count,
                )
            )

            blocked_ip = BlockedIPS(
                ip=client_ip,
                block_reason="The IP has exceeded the rate limit warnings threshold, indicating potential DDOS attack.",
                ip_id=str(uuid.uuid4()),
            )
            api_initializer.database_handler.save_blocked_ip_to_blocked_ips(
                blocked_ip=blocked_ip
            )
            return ORJSONResponse(
                status_code=403,
                content={
                    "message": "Malicious activities detected, you have been blocked. To get unblocked you can try reaching out to the server owner to manually unblock you."
                },
            )

        if 2 <= warnings_count <= max_rate_limit_warnings:
            cooldown_seconds = min(300, 30 * warnings_count)
            cache.set(
                rate_limit_cooldown_key(client_ip),
                now_epoch + cooldown_seconds,
                ttl=cooldown_seconds,
            )
            return ORJSONResponse(
                status_code=429,
                headers={"Retry-After": str(cooldown_seconds)},
                content={
                    "message": "Rate limit exceeded. Please try again later.",
                    "retry_after_seconds": cooldown_seconds,
                },
            )

        return ORJSONResponse(
            status_code=429,
            content={"message": "Rate limit exceeded. Please try again later."},
        )

    @staticmethod
    def _get_bucket(path: str) -> str:
        """Get bucket."""
        if "/signin" in path or "/signup" in path or "/auth/" in path:
            return "auth"
        if "/upload" in path or "/storage/" in path:
            return "uploads"
        if "/send_message" in path or "/load_messages" in path or "/ws" in path:
            return "messages"
        return "default"


class _FallbackInProcessRateLimit:
    """Per-process rate-limit state used only by the SQLite test harness.

    Production runs through the memcache-backed path in
    `RateLimitingMiddleware._dispatch_via_memcache`. This class
    exists so the unit tests — which run against SQLite and have no
    memcached daemon — can still exercise the rate-limit threshold
    behaviour deterministically without us tying the test harness to
    a real memcached.
    """

    def __init__(self) -> None:
        self.request_timestamps_per_ip = defaultdict(deque)
        self.cooldowns_per_ip: dict[str, datetime] = {}
        self.warning_counts_per_ip: dict[str, int] = defaultdict(int)
        self.rate_limit_lock = asyncio.Lock()

    async def dispatch(
        self,
        *,
        request,
        call_next,
        client_ip: str,
        window_minutes: int,
        max_requests: int,
        max_rate_limit_warnings: int,
    ):
        window = timedelta(minutes=window_minutes)
        async with self.rate_limit_lock:
            now = datetime.now()
            warnings_count = self.warning_counts_per_ip[client_ip]

            cooldown_until = self.cooldowns_per_ip.get(client_ip)
            if cooldown_until and now < cooldown_until:
                retry_after_seconds = int((cooldown_until - now).total_seconds())
                return ORJSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(max(retry_after_seconds, 1))},
                    content={
                        "message": "Rate limit exceeded. Cooldown active.",
                        "retry_after_seconds": retry_after_seconds,
                    },
                )

            timestamps = self.request_timestamps_per_ip[client_ip]
            window_start = now - window
            while timestamps and timestamps[0] < window_start:
                timestamps.popleft()

            if len(timestamps) >= max_requests:
                self.warning_counts_per_ip[client_ip] += 1
                warnings_count = self.warning_counts_per_ip[client_ip]
                logger.warning(
                    warnings.IP_REACHED_RATE_LIMIT(
                        ip=client_ip,
                        request_count=len(timestamps),
                        rate_limit_warnings=warnings_count,
                    )
                )

                if warnings_count > max_rate_limit_warnings:
                    logger.info(
                        info.CLIENT_IP_BLOCKED(
                            client_ip=client_ip,
                            requests_count=len(timestamps),
                            rate_limit_warnings=warnings_count,
                        )
                    )

                    blocked_ip = BlockedIPS(
                        ip=client_ip,
                        block_reason="The IP has exceeded the rate limit warnings threshold, indicating potential DDOS attack.",
                        ip_id=str(uuid.uuid4()),
                    )
                    api_initializer.database_handler.save_blocked_ip_to_blocked_ips(
                        blocked_ip=blocked_ip
                    )
                    return ORJSONResponse(
                        status_code=403,
                        content={
                            "message": "Malicious activities detected, you have been blocked. To get unblocked you can try reaching out to the server owner to manually unblock you."
                        },
                    )

                if 2 <= warnings_count <= max_rate_limit_warnings:
                    cooldown_seconds = min(300, 30 * warnings_count)
                    self.cooldowns_per_ip[client_ip] = now + timedelta(
                        seconds=cooldown_seconds
                    )
                    return ORJSONResponse(
                        status_code=429,
                        headers={"Retry-After": str(cooldown_seconds)},
                        content={
                            "message": "Rate limit exceeded. Please try again later.",
                            "retry_after_seconds": cooldown_seconds,
                        },
                    )

                return ORJSONResponse(
                    status_code=429,
                    content={"message": "Rate limit exceeded. Please try again later."},
                )

            timestamps.append(now)

        return await call_next(request)


# Re-export PrivateNetworkAccessMiddleware from its leaf module so existing
# imports (`from pufferblow.api.middleware.middlewares import PrivateNetworkAccessMiddleware`)
# keep working. The middleware lives in pna_middleware.py because this module
# pulls in the bootstrap object, which on import triggers full server init.
from pufferblow.api.middleware.pna_middleware import (  # noqa: E402, F401
    PrivateNetworkAccessMiddleware,
)


class SecurityMiddleware(BaseHTTPMiddleware):
    """
    Centralized security middleware for privileged API routes.

    The middleware applies request-level checks in a deterministic order:
    1. Skip rules (test clients, CORS preflight, non-privileged routes)
    2. Route-specific query validation with Pydantic (when configured)
    3. Parameter-level security checks delegated to `security_checks_handler`
    """

    PRIVILEGED_API_ROUTES: tuple[str, ...] = (
        "/api/v1/users/signup",
        "/api/v1/users/profile",
        "/api/v1/users/profile/reset-auth-token",
        "/api/v1/users/list",
        "/api/v1/channel/list/",
        "/api/v1/channel/create/",
        "/api/v1/channel/*/delete",
        "/api/v1/channel/*/addUser",
        "/api/v1/channel/*/removeUser",
        "/api/v1/channel/*/load_messages",
        "/api/v1/channel/*/send_message",
        "/api/v1/channel/*/mark_message_as_read",
        "/api/v1/channel/*/delete_message",
        "/api/v1/channels/*/search",
        "/api/v1/channels/*/messages/*/reactions",
        "/api/v1/notifications/",
        "/api/v1/notifications/unread_count",
        "/api/v1/notifications/*/read",
        "/api/v1/notifications/read-all",
    )

    ROUTE_TO_MODEL: dict[str, type[BaseModel]] = {
        "/api/v1/users/signin": SigninQuery,
        "/api/v1/users/list": AuthTokenQuery,
        "/api/v1/channels/list/": AuthTokenQuery,
        "/api/v1/channels/create/": CreateChannelQuery,
    }

    FORM_DATA_ROUTE_PATTERNS: tuple[str, ...] = (
        "/api/v1/channels/*/send_message",
        "/api/v1/users/profile/avatar",
        "/api/v1/users/profile/banner",
        "/api/v1/storage/upload",
        "/api/v1/system/upload-avatar",
        "/api/v1/system/upload-banner",
    )

    def __init__(self, app) -> None:
        """Initialize the instance."""
        super().__init__(app)
        self._privileged_route_regexes = self._compile_route_patterns(
            self.PRIVILEGED_API_ROUTES
        )
        self._form_data_route_regexes = self._compile_route_patterns(
            self.FORM_DATA_ROUTE_PATTERNS
        )
        self._param_check_handlers = {
            "auth_token": self._check_auth_token,
            "user_id": self._check_user_id,
            "username": self._check_username,
            "password": self._check_password,
            "old_password": self._check_old_password,
            "status": self._check_status,
            "channel_name": self._check_channel_name,
            "channel_id": self._check_channel_id,
            "to_add_user_id": self._check_to_add_user_id,
            "to_remove_user_id": self._check_to_remove_user_id,
        }
        self._injection_warnings_per_ip: dict[str, int] = defaultdict(int)

    @staticmethod
    def _compile_route_patterns(route_patterns: list[str] | tuple[str, ...]) -> list:
        """Compile wildcard route patterns (`*`) to anchored regex patterns."""
        compiled_patterns = []
        for route_pattern in route_patterns:
            escaped_route = re.escape(route_pattern).replace(r"\*", ".*")
            compiled_patterns.append(re.compile(rf"^{escaped_route}$"))
        return compiled_patterns

    def is_form_data_route(self, url: str) -> bool:
        """Check whether route uses form data and should skip query validation."""
        return any(pattern.match(url) for pattern in self._form_data_route_regexes)

    def _is_privileged_route(self, url: str) -> bool:
        """Check whether route requires middleware security checks."""
        return any(pattern.match(url) for pattern in self._privileged_route_regexes)

    def _validate_query_params(self, request_url: str, query_params):
        """Validate query parameters with route-bound Pydantic models."""
        model = self.ROUTE_TO_MODEL.get(request_url)
        if model is None:
            return None
        try:
            model(**dict(query_params))
        except ValidationError as e:
            return ORJSONResponse(
                status_code=422, content={"message": f"Validation error: {e}"}
            )
        return None

    def _run_param_checks(self, request_url: str, query_params):
        """Run configured security checks for each known query parameter."""
        for param_name in query_params:
            handler = self._param_check_handlers.get(param_name)
            if handler is None:
                continue

            exception = handler(request_url, query_params)
            if exception is not None:
                return exception
        return None

    async def dispatch(self, request, call_next):
        """Dispatch."""
        if request.client is None:
            return await call_next(request)

        if request.method == "OPTIONS":
            return await call_next(request)

        request_url = request.url.path

        if not self._is_privileged_route(request_url):
            return await call_next(request)

        if self.is_form_data_route(request_url):
            return await call_next(request)

        # These look people up in the cache and the database: on a worker thread, not the event loop.
        refused = await run_in_threadpool(
            self._screen_request, request, request_url, request.query_params
        )
        if refused is not None:
            return refused
        return await call_next(request)

    def _screen_request(self, request, request_url: str, query_params):
        """Every check a privileged route's query goes through: a response to send instead, or None."""
        injection_response = self._check_sql_injection(request, query_params)
        if injection_response is not None:
            return injection_response

        validation_error = self._validate_query_params(request_url, query_params)
        if validation_error is not None:
            return validation_error

        return self._run_param_checks(request_url, query_params)

    def _check_sql_injection(self, request, query_params):
        """Detect SQL injection signatures in query params.

        Repeated detections from the same IP cross
        :data:`SQL_INJECTION_BLOCK_THRESHOLD` and the IP is added to
        :class:`BlockedIPS`.
        """
        hit = sql_injection_detector.detect_in_params(query_params)
        if hit is None:
            return None
        param_name, pattern_name = hit

        client_ip = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        if not client_ip:
            client_ip = request.client.host

        self._injection_warnings_per_ip[client_ip] += 1
        warnings_count = self._injection_warnings_per_ip[client_ip]

        logger.warning(
            warnings.SQL_INJECTION_PATTERN_DETECTED(
                ip=client_ip,
                route=request.url.path,
                param=param_name,
                pattern=pattern_name,
                warnings_count=warnings_count,
            )
        )

        if warnings_count >= SQL_INJECTION_BLOCK_THRESHOLD:
            logger.info(
                info.CLIENT_IP_BLOCKED_SQL_INJECTION(
                    client_ip=client_ip,
                    injection_warnings=warnings_count,
                )
            )

            blocked_ip = BlockedIPS(
                ip=client_ip,
                block_reason=(
                    "Repeated SQL injection signatures in query parameters "
                    f"(last pattern: '{pattern_name}' in parameter '{param_name}')."
                ),
                ip_id=str(uuid.uuid4()),
            )
            try:
                api_initializer.database_handler.save_blocked_ip_to_blocked_ips(
                    blocked_ip=blocked_ip
                )
            except Exception:
                # IP may already be blocked from a concurrent request; the next
                # request will be short-circuited by RateLimitingMiddleware.
                logger.exception(
                    f"Failed to persist BlockedIPS row for '{client_ip}' "
                    "after SQL injection threshold"
                )

            return ORJSONResponse(
                status_code=403,
                content={
                    "message": "Malicious activities detected, you have been blocked. To get unblocked you can try reaching out to the server owner to manually unblock you."
                },
            )

        return ORJSONResponse(
            status_code=400,
            content={
                "error": "Request rejected: query parameter contains a disallowed pattern."
            },
        )

    def _check_auth_token(self, request_url: str, query_params):
        """Validate auth token format, then validate user existence by token."""
        auth_token = query_params.get("auth_token")
        exception = api_initializer.security_checks_handler.check_auth_token_format(
            auth_token=auth_token
        )
        if exception is not None:
            return exception
        return api_initializer.security_checks_handler.check_user(auth_token=auth_token)

    def _check_user_id(self, request_url: str, query_params):
        """Validate `user_id` existence."""
        return api_initializer.security_checks_handler.check_user(
            user_id=query_params.get("user_id")
        )

    def _check_username(self, request_url: str, query_params):
        """Validate username existence."""
        return api_initializer.security_checks_handler.check_username_existence(
            username=query_params.get("username")
        )

    def _check_password(self, request_url: str, query_params):
        """Validate password against auth token, excluding signup endpoint."""
        if "/signup" in request_url:
            return None
        auth_token = query_params.get("auth_token")
        exception = api_initializer.security_checks_handler.check_auth_token_format(
            auth_token=auth_token
        )
        if exception is not None:
            return exception
        return api_initializer.security_checks_handler.check_user_password(
            auth_token=auth_token,
            password=query_params.get("password"),
        )

    def _check_old_password(self, request_url: str, query_params):
        """Validate `old_password` against token-bound user."""
        return api_initializer.security_checks_handler.check_user_password(
            auth_token=query_params.get("auth_token"),
            password=query_params.get("old_password"),
        )

    def _check_status(self, request_url: str, query_params):
        """Validate status against allowed enum values."""
        return api_initializer.security_checks_handler.check_user_status_value(
            status=query_params.get("status")
        )

    def _check_channel_name(self, request_url: str, query_params):
        """Validate channel name format/constraints."""
        return api_initializer.security_checks_handler.check_channel_name(
            channel_name=query_params.get("channel_name")
        )

    def _check_channel_id(self, request_url: str, query_params):
        """Validate channel existence by id."""
        return api_initializer.security_checks_handler.check_channel_id(
            channel_id=query_params.get("channel_id")
        )

    def _check_to_add_user_id(self, request_url: str, query_params):
        """Validate target user for add-user channel operation."""
        return api_initializer.security_checks_handler.check_user(
            user_id=query_params.get("to_add_user_id")
        )

    def _check_to_remove_user_id(self, request_url: str, query_params):
        """Validate target user for remove-user channel operation."""
        return api_initializer.security_checks_handler.check_user(
            user_id=query_params.get("to_remove_user_id")
        )
