import json
import uuid

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Body,
    Depends,
    Form,
    UploadFile,
    exceptions,
)
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from loguru import logger
from sqlalchemy.exc import IntegrityError

from pufferblow.api.dependencies import get_current_user, require_server_owner
from pufferblow.api.schemas import (
    AuthTokenQuery,
    DeleteAccountRequest,
    EditProfileRequest,
    EmailResetRequest,
    IssueResetCodeRequest,
    JoinServerRequest,
    NewRecoveryCodesRequest,
    RecoverAccountRequest,
    ResetTokenRequest,
    SetEmailRequest,
    SigninQuery,
    SignupRequest,
    UserProfileRequest,
    VerifyEmailRequest,
)
from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.errors import ApiError, ErrorCode
from pufferblow.core.logger.msgs import info
from pufferblow.core.utils.is_able_to_update import is_able_to_update
from pufferblow.database.tables.activity_audit import ActivityAudit
from pufferblow.services.appearance.appearance import (
    VALID_AVATAR_KINDS,
    VALID_BANNER_KINDS,
    generate_shuffle_seed,
    is_valid_hex_color,
)
from pufferblow.services.appearance.default_art import (
    apply_chosen_look,
    plan_appearance_update,
)
from pufferblow.services.appearance.profile_settings import (
    ABOUT_MAX,
    CUSTOM_STATUS_MAX,
    PRONOUNS_MAX,
    ProfileSettingsError,
    check_text_length,
    effective_profile_settings,
    merge_profile_settings,
)
from pufferblow.services.audit.recorder import record
from pufferblow.services.auth import account_email, account_recovery
from pufferblow.services.email import mailer
from pufferblow.services.instance.join_announce import announce_join_request
from pufferblow.services.instance.join_policy import ACTIVE, PENDING, JoinPolicy
from pufferblow.services.notifications.notifications_manager import is_reserved_username
from pufferblow.services.users.user_manager import DELETED_PREFIX

router = APIRouter(prefix="/api/v1/users")


# ── Credential validation rules ──────────────────────────────────
#
# Both rules are enforced at the route layer (rather than the
# Pydantic schema) so we can raise a typed ``ApiError`` with the
# right code instead of an unstructured 422 from Pydantic. Clients
# can highlight the offending input via ``details.field``.
#
# Rules picked for v1:
#
#   * Username: 3–32 chars, ASCII letters / digits / ``._-``.
#     Same character class GitHub, Discord, and most chat apps use.
#     Case-insensitive uniqueness happens server-side in the
#     manager — these rules are about format, not collision.
#
#   * Password: 8 chars minimum. No max because forcing a max
#     pushes users into weaker patterns; we cap at 256 only as a
#     denial-of-service guard. No complexity classes — NIST 800-63B
#     deprecates the "must have a digit AND a symbol" school for
#     length-first guidance.
#
# Operators that want stricter rules can layer their own auth
# proxy / IdP in front of the instance and disable signups here.

import re

_USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
_PASSWORD_MIN_LENGTH = 8
_PASSWORD_MAX_LENGTH = 256


def _checked_text(field: str, value: str, limit: int) -> str:
    """A profile text field, trimmed, or a clear 400 naming the field and its limit."""
    try:
        return check_text_length(field, value, limit)
    except ProfileSettingsError as exc:
        raise ApiError(
            ErrorCode.VALIDATION_FIELD_RANGE,
            message=str(exc),
            details={"field": field, "max": limit},
        ) from exc


def _validate_username_format(username: str) -> None:
    """Raise ``auth.username_invalid`` if the username doesn't match.

    Does not check uniqueness — that happens against the database
    in a separate step.
    """
    if not _USERNAME_PATTERN.match(username or ""):
        raise ApiError(
            ErrorCode.AUTH_USERNAME_INVALID,
            message=f"Username failed pattern check: {username!r}",
            details={"field": "username"},
        )
    # Names like "everyone" belong to mentions, not to people; this guards sign-up and renaming alike.
    # The name an erased account is left under is nobody's to take (signing up, renaming, any path).
    if is_reserved_username(username) or username.strip().lower().startswith(
        DELETED_PREFIX
    ):
        raise ApiError(
            ErrorCode.AUTH_USERNAME_INVALID,
            message=f"Username is reserved: {username!r}",
            details={"field": "username", "reason": "reserved"},
        )


def _validate_password_strength(password: str) -> None:
    """Raise ``auth.password_too_weak`` when the password violates
    one or more rules. ``details.rules`` enumerates which checks
    failed so the client can show targeted helper text.
    """
    failed: list[str] = []
    if len(password) < _PASSWORD_MIN_LENGTH:
        failed.append("min_length")
    if len(password) > _PASSWORD_MAX_LENGTH:
        failed.append("max_length")
    if failed:
        raise ApiError(
            ErrorCode.AUTH_PASSWORD_TOO_WEAK,
            message=f"Password failed rules: {failed}",
            details={
                "field": "password",
                "rules": failed,
                "min_length": _PASSWORD_MIN_LENGTH,
                "max_length": _PASSWORD_MAX_LENGTH,
            },
        )


@router.get("", status_code=200)
def users_route():
    """Users route."""
    return {"status_code": 200, "description": "This is the main users route"}


@router.post("/signup", status_code=201)
async def signup_new_user(request: SignupRequest, background: BackgroundTasks):
    """Create a new account on this instance.

    Pufferblow accounts are LOCAL to the instance they're created
    on — there's no central directory. The username is unique
    within this instance and case-insensitive at the comparison
    layer. Password rules are enforced by the home server's
    configuration.

    On success returns the full session-token pair
    (`auth_token` + `refresh_token`) so the caller can sign in
    immediately without a second round-trip — the same shape
    `/signin` returns.

    Returns 409 if the username already exists, 503 if the
    administrator hasn't run `pufferblow setup` yet.
    """
    # Pre-flight: instance must have completed setup before any
    # account can be created. The friendlier user_message comes
    # from the registry default; we keep the operator-oriented
    # ``message`` for the audit log so the cause is unambiguous.
    if api_initializer.database_handler.get_server() is None:
        raise ApiError(
            ErrorCode.AUTH_SIGNUP_DISABLED,
            message=(
                "This instance has not been initialized. The administrator "
                "must run `pufferblow setup` before accounts can be created."
            ),
        )

    # Format checks happen BEFORE the uniqueness query so a clearly
    # malformed username doesn't burn a database round-trip. Both
    # raise typed errors with ``details.field`` so the client can
    # highlight the input.
    _validate_username_format(request.username)
    _validate_password_strength(request.password)

    config = api_initializer.config
    email = account_email.normalize(request.email)
    if request.email and not mailer.configured(config):
        raise ApiError(ErrorCode.AUTH_EMAIL_NOT_CONFIGURED)
    must_verify = config.EMAIL_REQUIRE_VERIFICATION and mailer.configured(config)
    # A server that can send mail registers nobody without an address.
    if mailer.configured(config):
        if email is None:
            raise ApiError(ErrorCode.AUTH_EMAIL_INVALID, details={"field": "email"})
        _check_new_address(email)

    if api_initializer.user_manager.check_username(
        request.username
    ) or api_initializer.activitypub_manager.is_community_name(request.username):
        raise ApiError(
            ErrorCode.AUTH_USERNAME_TAKEN,
            details={"field": "username", "username": request.username},
        )

    # The server decides who comes in (open / invite code / request), the same way for everyone: this may raise.
    admission = JoinPolicy(api_initializer.database_handler).admit(request.invite_code)

    # Hashing the password takes a moment on purpose: off the event loop.
    user_data = await run_in_threadpool(
        api_initializer.user_manager.sign_up,
        username=request.username,
        password=request.password,
        membership_status=ACTIVE if admission == ACTIVE else PENDING,
    )

    logger.info(info.INFO_NEW_USER_SIGNUP_SUCCESSFULLY(user=user_data))
    # Shown this once: the only way back in without the owner if the password is lost.
    recovery_codes = account_recovery.new_recovery_codes(
        api_initializer.database_handler, str(user_data.user_id)
    )
    if email:
        try:
            mail = account_email.set_address(
                api_initializer.database_handler,
                str(user_data.user_id),
                request.username,
                email,
            )
        except IntegrityError as exc:
            # Someone registered it in the same instant: take this account back.
            api_initializer.user_manager.delete_account(str(user_data.user_id))
            raise ApiError(ErrorCode.AUTH_EMAIL_TAKEN) from exc
        if must_verify:
            api_initializer.database_handler.await_email_verification(
                str(user_data.user_id)
            )
        background.add_task(mailer.send, config, mail)

    if admission == PENDING:
        join_request = api_initializer.database_handler.create_join_request(
            kind="local",
            handle=request.username,
            user_id=str(user_data.user_id),
            message=request.message,
        )
        await announce_join_request(join_request)
        return JSONResponse(
            status_code=202,
            background=background,
            content={
                "status_code": 202,
                "status": "pending",
                "message": "Your request to join was sent. You can sign in once a moderator approves it.",
                "request_id": join_request["request_id"],
                "recovery_codes": recovery_codes,
            },
        )

    api_initializer.database_handler.create_activity_audit_entry(
        ActivityAudit(
            activity_id=str(uuid.uuid4()),
            activity_type="user_joined",
            user_id=str(user_data.user_id),
            title=f"User {request.username} joined the server",
            description=f"New user {request.username} has successfully registered",
            metadata_json=json.dumps(
                {
                    "username": request.username,
                    "user_id": str(user_data.user_id),
                    "joined_at": user_data.created_at.isoformat(),
                }
            ),
        )
    )

    if must_verify:
        return JSONResponse(
            status_code=202,
            background=background,
            content={
                "status_code": 202,
                "status": "verify_email",
                "message": "Enter the code sent to your email address, then sign in.",
                "recovery_codes": recovery_codes,
            },
        )

    session_tokens = api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user_data.user_id),
        origin_server=user_data.origin_server,
    )

    return {
        "status_code": 201,
        "message": "Account created successfully",
        "recovery_codes": recovery_codes,
        "auth_token": session_tokens["access_token"],
        "refresh_token": session_tokens["refresh_token"],
        "token_type": session_tokens["token_type"],
        "auth_token_expire_time": session_tokens["access_token_expires_at"],
        "refresh_token_expire_time": session_tokens["refresh_token_expires_at"],
    }


@router.post("/signin", status_code=200)
def signin_user(body: SigninQuery):
    """Sign in to this instance with a username + password, sent as a JSON body.

    Returns the same session-token pair as `/signup`. See `_sign_in` for the failure modes.
    """
    return _sign_in(body.username, body.password)


@router.get("/signin", status_code=200, deprecated=True)
def signin_user_with_query(query: SigninQuery = Depends()):
    """Deprecated: the same sign-in with the credentials in the query string.

    A password in the URL ends up in access logs, proxies and browser history. Kept so older
    clients keep working; use `POST /signin`.
    """
    return _sign_in(query.username, query.password)


def _username_for(identifier: str) -> str:
    """The username meant by a username, or by an address its account has verified."""
    if "@" in identifier and not api_initializer.user_manager.check_username(
        username=identifier
    ):
        user_id = account_email.verified_owner(
            api_initializer.database_handler, identifier
        )
        if user_id:
            return api_initializer.database_handler.get_user(user_id=user_id).username
    return identifier


def _for_log(identifier: str) -> str:
    """Addresses are not written to logs."""
    return "an email address" if "@" in identifier else repr(identifier)


def _sign_in(username: str, password: str) -> dict:
    """Check the credentials and issue a session. ``username`` may be a verified email address.

    Failure modes:

      - 401 — wrong password.
      - 403 — account is banned, OR the account exists but
        belongs to a different instance and this instance refuses
        to issue tokens for it.
      - 404 — username doesn't exist on this instance.
    """
    # Enumeration resistance: "username not found" and "wrong
    # password" must look identical on the wire. We collapse both
    # into ``auth.invalid_credentials`` with the same user_message.
    # The server-side ``message`` field carries the specific reason
    # for logs so operators can still debug — only the public
    # surface stays generic.
    username = _username_for(username)
    if username.lower().startswith(
        DELETED_PREFIX
    ) or not api_initializer.user_manager.check_username(username=username):
        raise ApiError(
            ErrorCode.AUTH_INVALID_CREDENTIALS,
            message=f"Sign-in attempt for unknown account: {_for_log(username)}",
        )

    user, is_signin_successful, failure_reason = api_initializer.user_manager.sign_in(
        username=username, password=password
    )
    if not is_signin_successful:
        if failure_reason == "instance_mismatch":
            raise ApiError(
                ErrorCode.AUTH_INSTANCE_MISMATCH,
                details={"home_server": getattr(user, "origin_server", None)},
            )
        if failure_reason == "membership_pending":
            raise ApiError(ErrorCode.AUTH_MEMBERSHIP_PENDING)
        if failure_reason == "membership_denied":
            raise ApiError(ErrorCode.AUTH_MEMBERSHIP_DENIED)
        if failure_reason == "email_unverified":
            raise ApiError(ErrorCode.AUTH_EMAIL_UNVERIFIED)
        if failure_reason == "membership_removed":
            raise ApiError(ErrorCode.AUTH_MEMBERSHIP_REMOVED)
        if failure_reason == "banned":
            raise ApiError(
                ErrorCode.AUTH_USER_BANNED,
                details={"user_id": str(getattr(user, "user_id", "")) or None},
            )
        # Default branch: wrong password. Collapsed to the same
        # generic shape as "unknown username" above.
        raise ApiError(
            ErrorCode.AUTH_INVALID_CREDENTIALS,
            message=f"Sign-in attempt with wrong password for {_for_log(username)}",
        )

    api_initializer.database_handler.create_activity_audit_entry(
        ActivityAudit(
            activity_id=str(uuid.uuid4()),
            activity_type="user_signed_in",
            user_id=str(user.user_id),
            title=f"User {username} signed in",
            description=f"User {username} successfully signed in to their account",
            metadata_json=json.dumps(
                {
                    "username": username,
                    "user_id": str(user.user_id),
                    "signin_method": "password",
                }
            ),
        )
    )

    session_tokens = api_initializer.auth_token_manager.issue_session_tokens(
        user_id=str(user.user_id),
        origin_server=user.origin_server,
    )
    return {
        "status_code": 200,
        "message": "Signin successfully",
        "auth_token": session_tokens["access_token"],
        "refresh_token": session_tokens["refresh_token"],
        "token_type": session_tokens["token_type"],
        "auth_token_expire_time": session_tokens["access_token_expires_at"],
        "refresh_token_expire_time": session_tokens["refresh_token_expires_at"],
    }


@router.post("/profile", status_code=200)
def users_profile_route(request: UserProfileRequest):
    """Users profile route."""
    user_id = get_current_user(request.auth_token)
    target_user_id = request.user_id if request.user_id else user_id
    is_account_owner = api_initializer.auth_token_manager.check_users_auth_token(
        user_id=target_user_id, raw_auth_token=request.auth_token
    )
    # Thread the viewer id through so the manager can apply the
    # block-privacy scrub when the target has the viewer blocked.
    # Account-owner reads bypass the scrub inside the manager.
    user_data = api_initializer.user_manager.user_profile(
        user_id=target_user_id,
        is_account_owner=is_account_owner,
        viewer_user_id=user_id,
    )
    return {"status_code": 200, "user_data": user_data}


@router.put("/profile", status_code=200)
async def edit_users_profile_route(request: EditProfileRequest):
    """Edit users profile route."""
    user_id = await run_in_threadpool(get_current_user, request.auth_token)

    if request.new_username is not None:
        # Format check before uniqueness query — same cost-saving
        # ordering as the signup route.
        _validate_username_format(request.new_username)
        if api_initializer.user_manager.check_username(
            username=request.new_username
        ) or api_initializer.activitypub_manager.is_community_name(
            request.new_username
        ):
            raise ApiError(
                ErrorCode.AUTH_USERNAME_TAKEN,
                details={"field": "new_username", "username": request.new_username},
            )
        api_initializer.user_manager.update_username(
            user_id=user_id, new_username=request.new_username
        )
        api_initializer.activitypub_manager.announce_profile(user_id)
        return {"status_code": 200, "message": "username updated successfully"}

    if request.status is not None:
        try:
            normalized_status = (
                await api_initializer.websockets_manager.update_user_presence_status(
                    user_id=user_id,
                    status=request.status,
                    source="http_profile_update",
                )
            )
        except ValueError as exc:
            raise exceptions.HTTPException(status_code=422, detail=str(exc)) from exc

        return {
            "status_code": 200,
            "message": "Status updated successfully",
            "status": normalized_status,
        }

    if request.new_password is not None:
        # The current password is what stands between a stolen session token and a taken-over
        # account, so it is checked, not just required to be present.
        if not request.old_password or not await run_in_threadpool(
            api_initializer.user_manager.check_user_password,
            user_id=user_id,
            password=request.old_password,
        ):
            raise ApiError(
                ErrorCode.AUTH_RESET_PASSWORD_WRONG,
                message=f"Password change for {user_id} refused: current password missing or wrong",
                details={"field": "old_password"},
            )
        await run_in_threadpool(
            api_initializer.user_manager.update_user_password,
            user_id=user_id,
            new_password=request.new_password,
        )
        return {"status_code": 200, "message": "Password updated successfully"}

    if request.about is not None:
        about = _checked_text("about", request.about, ABOUT_MAX)
        api_initializer.user_manager.update_user_about(user_id=user_id, new_about=about)
        api_initializer.activitypub_manager.announce_profile(user_id)
        return {"status_code": 200, "message": "About updated successfully"}

    if request.pronouns is not None or request.custom_status is not None:
        pronouns = (
            None
            if request.pronouns is None
            else _checked_text("pronouns", request.pronouns, PRONOUNS_MAX)
        )
        custom_status = (
            None
            if request.custom_status is None
            else _checked_text(
                "custom_status", request.custom_status, CUSTOM_STATUS_MAX
            )
        )
        api_initializer.database_handler.update_user_profile_text(
            user_id=user_id, pronouns=pronouns, custom_status=custom_status
        )
        return {
            "status_code": 200,
            "message": "Profile updated successfully",
            "pronouns": pronouns,
            "custom_status": custom_status,
        }

    raise exceptions.HTTPException(
        status_code=400, detail="No update payload was provided"
    )


@router.post("/profile/avatar", status_code=201)
async def upload_user_avatar_route(
    auth_token: str = Form(..., description="User's authentication token"),
    file: UploadFile = Form(..., description="Avatar image file"),
):
    """Upload a new avatar for the authenticated user.

    Multipart form upload. The image is deduped by content hash
    (so re-uploading the same avatar doesn't double-store), a
    32 px WebP LQIP is generated synchronously, and AVIF
    optimization is queued for the background. The response
    carries both `avatar_url` (full image) and `avatar_lqip_url`
    (low-quality placeholder) so the client can render the
    LQIP-blur preview on the next paint without a follow-up
    profile fetch.

    Size + extension limits come from the instance's
    `max_image_size_mb` / `allowed_images_extensions` settings.
    """
    from pufferblow.services.users.user_manager import _resolve_storage_lqip_url

    user_id = await run_in_threadpool(get_current_user, auth_token)
    avatar_url, is_duplicate = await api_initializer.user_manager.update_user_avatar(
        user_id=user_id, avatar_file=file
    )
    api_initializer.activitypub_manager.announce_profile(user_id)
    # Return the LQIP URL alongside the full URL so the client can
    # immediately swap to a placeholder-with-blur render of the
    # just-uploaded avatar without a second profile fetch.
    lqip_url = _resolve_storage_lqip_url(avatar_url, api_initializer.database_handler)
    return {
        "status_code": 201,
        "message": (
            "Avatar updated via existing file (duplicate detected)"
            if is_duplicate
            else "Avatar uploaded successfully"
        ),
        "avatar_url": avatar_url,
        "avatar_lqip_url": lqip_url,
        "duplicate_status": "existing" if is_duplicate else "new",
    }


@router.post("/profile/banner", status_code=201)
async def upload_user_banner_route(
    auth_token: str = Form(..., description="User's authentication token"),
    file: UploadFile = Form(..., description="Banner image file"),
):
    """Upload user banner route."""
    from pufferblow.services.users.user_manager import _resolve_storage_lqip_url

    user_id = await run_in_threadpool(get_current_user, auth_token)
    banner_url, is_duplicate = await api_initializer.user_manager.update_user_banner(
        user_id=user_id, banner_file=file
    )
    lqip_url = _resolve_storage_lqip_url(banner_url, api_initializer.database_handler)
    return {
        "status_code": 201,
        "message": (
            "Banner updated via existing file (duplicate detected)"
            if is_duplicate
            else "Banner uploaded successfully"
        ),
        "banner_url": banner_url,
        "banner_lqip_url": lqip_url,
        "duplicate_status": "existing" if is_duplicate else "new",
    }


@router.put("/profile/appearance", status_code=200)
def update_profile_appearance_route(
    auth_token: str = Body(..., embed=True),
    avatar_kind: str | None = Body(default=None),
    banner_kind: str | None = Body(default=None),
    accent_color: str | None = Body(default=None),
    shuffle_avatar_seed: bool = Body(default=False),
    profile_settings: dict | None = Body(default=None),
):
    """Switch the viewer's appearance mode without uploading a new file.

    Body (all optional):
        avatar_kind: 'identicon' | 'image'. 'identicon' is the default
            puffer art: a real file the server hosts, written into
            avatar_url. Use it to revert from a custom upload.
            'image' is only honoured while there is an upload to go
            back to.
        banner_kind: 'default' | 'solid' | 'image'. 'default' is the
            hosted default banner (written into banner_url); 'solid'
            clears the banner image so accent_color shows.
        accent_color: hex '#RRGGBB' — applied when banner_kind='solid'.
            Picker UI is expected to enforce a palette, but any valid
            hex is accepted server-side.
        shuffle_avatar_seed: when true, regenerate the seed so the user
            gets different default art. Useful for
            the 'I don't like my default' case.
        profile_settings: a (partial) object of profile customisation
            choices: frame, colours, card theme and effect, banner
            pattern, name style, links, sections and so on. Only the keys sent change; see
            ``pufferblow.services.appearance.profile_settings`` for the allowed values.
    """
    user_id = get_current_user(auth_token)

    # Validate everything up front. We want either "all valid" or "no
    # mutation" — partial application would leave the user with a
    # half-applied update that's hard to reason about.
    if avatar_kind is not None and avatar_kind not in VALID_AVATAR_KINDS:
        raise exceptions.HTTPException(
            status_code=400,
            detail=f"avatar_kind must be one of {sorted(VALID_AVATAR_KINDS)}",
        )
    if banner_kind is not None and banner_kind not in VALID_BANNER_KINDS:
        raise exceptions.HTTPException(
            status_code=400,
            detail=f"banner_kind must be one of {sorted(VALID_BANNER_KINDS)}",
        )
    if accent_color is not None and not is_valid_hex_color(accent_color):
        raise exceptions.HTTPException(
            status_code=400,
            detail="accent_color must be a '#RRGGBB' hex string",
        )

    new_seed = generate_shuffle_seed() if shuffle_avatar_seed else None

    current = api_initializer.database_handler.get_user(user_id=user_id)
    new_settings = None
    if profile_settings is not None:
        try:
            new_settings = merge_profile_settings(
                current.profile_settings, profile_settings
            )
        except ProfileSettingsError as exc:
            raise ApiError(
                ErrorCode.VALIDATION_FIELD_RANGE,
                message=str(exc),
                details={"field": exc.field},
            ) from exc

    # The URLs follow the kinds, so a client that only reads avatar_url / banner_url is never out of step.
    plan = plan_appearance_update(
        stable_id=str(user_id),
        current_seed=current.avatar_seed,
        current_avatar_url=current.avatar_url,
        current_banner_url=current.banner_url,
        avatar_kind=avatar_kind,
        banner_kind=banner_kind,
        new_seed=new_seed,
    )
    if new_settings is not None:
        # The default art follows the face and colour they chose, so every client shows it.
        before = effective_profile_settings(current.profile_settings)
        plan = apply_chosen_look(
            plan,
            seed=new_seed or current.avatar_seed or str(user_id),
            avatar_kind=plan.avatar_kind or current.avatar_kind,
            banner_kind=plan.banner_kind or current.banner_kind,
            current_avatar_url=current.avatar_url,
            current_banner_url=current.banner_url,
            expression=new_settings["expression"],
            tone=new_settings["tone"],
            had_choice=bool(before["expression"] or before["tone"]),
        )
    api_initializer.database_handler.update_user_appearance(
        user_id=user_id,
        avatar_kind=plan.avatar_kind,
        banner_kind=plan.banner_kind,
        accent_color=accent_color,
        avatar_seed=new_seed,
        avatar_url=plan.avatar_url,
        banner_url=plan.banner_url,
        profile_settings=new_settings,
    )
    api_initializer.activitypub_manager.announce_profile(user_id)
    return {
        "status_code": 200,
        "message": "Appearance updated",
        "profile_settings": new_settings,
        "avatar_kind": plan.avatar_kind,
        "banner_kind": plan.banner_kind,
        "accent_color": accent_color,
        "avatar_seed": new_seed,
        "avatar_url": plan.avatar_url,
        "banner_url": plan.banner_url,
    }


@router.post("/profile/reset-auth-token", status_code=200)
def reset_users_auth_token_route(request: ResetTokenRequest):
    """Reset users auth token route."""
    user_id = get_current_user(request.auth_token)
    # Reset endpoint deliberately uses a SPECIFIC "wrong password"
    # code rather than the enumeration-safe ``invalid_credentials``
    # used by /signin. The user is authenticated and on a settings
    # page; they just typed their current password and a vague
    # message would be a UX failure here.
    if not api_initializer.user_manager.check_user_password(
        user_id=user_id, password=request.password
    ):
        logger.info(info.INFO_RESET_USER_AUTH_TOKEN_FAILED(user_id=user_id))
        raise ApiError(
            ErrorCode.AUTH_RESET_PASSWORD_WRONG,
            details={"field": "password"},
        )

    updated_at = api_initializer.database_handler.get_auth_tokens_updated_at(
        user_id=user_id
    )
    if updated_at is not None and not is_able_to_update(
        updated_at=updated_at, suspend_time=2
    ):
        logger.info(info.INFO_AUTH_TOKEN_SUSPENSION_TIME(user_id=user_id))
        raise ApiError(
            ErrorCode.AUTH_RESET_COOLDOWN,
            retry_after_seconds=2,
        )

    user = api_initializer.database_handler.get_user(user_id=user_id)
    session_tokens = api_initializer.auth_token_manager.issue_session_tokens(
        user_id=user_id,
        origin_server=user.origin_server,
    )

    return {
        "status_code": 200,
        "message": "auth_token reset successfully",
        "auth_token": session_tokens["access_token"],
        "refresh_token": session_tokens["refresh_token"],
        "token_type": session_tokens["token_type"],
        "auth_token_expire_time": session_tokens["access_token_expires_at"],
        "refresh_token_expire_time": session_tokens["refresh_token_expires_at"],
    }


@router.get("/list", status_code=200)
def list_users_route(query: AuthTokenQuery = Depends()):
    """List users route."""
    viewer_user_id = get_current_user(query.auth_token)
    users = api_initializer.user_manager.list_users(
        viewer_user_id=viewer_user_id, auth_token=query.auth_token
    )
    return {"status_code": 200, "users": users}


# ── Joined-servers (federation) ──────────────────────────────────────
#
# Each user carries a list of remote-instance host:port identifiers in
# Users.joined_servers_ids. Since the v1.0 server_id rewrite the
# server_id IS the addressable host:port, so "joining" a server now
# means appending its domain to that list — the client can talk to it
# directly via the same protocol the home instance speaks.
#
# What this endpoint pair does NOT do:
#   - Federate the user's identity to the remote server. The remote
#     doesn't yet know the user exists.
#   - Subscribe to channel-list updates. The client polls /channel/list
#     against the remote on demand.
#
# Both are roadmap items; today the server "join" is local bookkeeping
# so the client knows which remote APIs to also query. That's enough
# to make the rail render extra avatars and let the user navigate to
# their public channels.


@router.get("/joined-servers", status_code=200)
def list_joined_servers_route(query: AuthTokenQuery = Depends()):
    """Return the caller's joined-server identifiers.

    Returns the raw list of host:port strings; the client resolves
    each to a server_info payload on its own (the home instance can
    only speak for itself).
    """
    user_id = get_current_user(query.auth_token)
    user = api_initializer.database_handler.get_user(user_id=user_id)
    if user is None:
        raise exceptions.HTTPException(status_code=404, detail="User not found")
    return {
        "status_code": 200,
        "joined_servers": list(user.joined_servers_ids or []),
        "origin_server": user.origin_server,
    }


@router.post("/joined-servers", status_code=201)
def join_server_route(request: JoinServerRequest):
    """Join a remote Pufferblow instance.

    Validates that ``target`` is reachable and identifies itself as
    a Pufferblow server before persisting. The probe uses the
    target's public ``/api/v1/system/server-info`` endpoint — no
    secret exchange, no actor handshake. That's deliberate for v1.0:
    join semantics are "follow this server's public surface", not
    "create an account there".
    """
    user_id = get_current_user(request.auth_token)
    ok, error_code, server_info = api_initializer.user_manager.join_server(
        user_id=user_id, target=request.target
    )
    if not ok:
        status = {
            "unreachable": 502,
            "not_pufferblow": 502,
            "self_join": 409,
            "invalid_target": 400,
        }.get(error_code or "", 400)
        raise exceptions.HTTPException(
            status_code=status,
            detail={
                "code": error_code,
                "message": _join_error_message(error_code),
            },
        )

    return {
        "status_code": 201,
        "server_info": server_info,
    }


@router.post("/joined-servers/leave", status_code=200)
def leave_server_route(request: JoinServerRequest):
    """Drop a remote instance from the caller's joined-servers list.

    Same payload shape as the join endpoint. ``target`` is the
    server_id (host:port) to drop. The home instance can't be
    dropped via this path — see UserManager.leave_server.

    Modeled as POST rather than DELETE because the body carries
    auth_token + target, and HTTP DELETE with a body is poorly
    supported across some intermediate proxies / fetch clients
    (notably the renderer's apiClient.delete which routes params
    as a query string instead of a body).
    """
    user_id = get_current_user(request.auth_token)
    ok, error_code = api_initializer.user_manager.leave_server(
        user_id=user_id, target=request.target
    )
    if not ok:
        status = {
            "cannot_leave_home": 409,
            "user_not_found": 404,
            "invalid_target": 400,
        }.get(error_code or "", 400)
        raise exceptions.HTTPException(
            status_code=status,
            detail={
                "code": error_code,
                "message": _leave_error_message(error_code),
            },
        )
    return {"status_code": 200}


def _join_error_message(code: str | None) -> str:
    """Human-readable mapping for join failures.

    Kept inline (not a util) because no other route surfaces these
    codes and the messages are tightly coupled to the route copy.
    """
    return {
        "unreachable": (
            "Could not reach that instance. Check the address and try again."
        ),
        "not_pufferblow": (
            "That host answered but doesn't look like a Pufferblow instance."
        ),
        "self_join": "You're already on this instance — you can't join your own home.",
        "invalid_target": "The instance address looks malformed.",
    }.get(code or "", "Could not join that instance.")


def _leave_error_message(code: str | None) -> str:
    return {
        "cannot_leave_home": (
            "You can't leave your home instance — that's the account "
            "you signed up on."
        ),
        "user_not_found": "That account no longer exists.",
        "invalid_target": "The instance address looks malformed.",
    }.get(code or "", "Could not leave that instance.")


@router.post("/delete", status_code=200)
async def delete_account_route(request: DeleteAccountRequest) -> dict:
    """Delete your own account. Only the person it belongs to can do this (not staff), and has to give their password.

    What they wrote stays, shown as "Deleted user". The server owner has to hand the server over first.
    """
    user_id = await run_in_threadpool(get_current_user, request.auth_token)
    users = api_initializer.user_manager
    if users.is_server_owner(user_id=user_id):
        raise ApiError(ErrorCode.ACCOUNT_OWNER_CANNOT_DELETE)
    if not await run_in_threadpool(
        users.check_user_password, user_id=user_id, password=request.password
    ):
        raise ApiError(ErrorCode.AUTH_INVALID_CREDENTIALS)
    username = api_initializer.database_handler.get_user(user_id=user_id).username
    farewell = api_initializer.activitypub_manager.farewell(user_id)
    users.delete_account(user_id)
    await farewell
    await api_initializer.websockets_manager.disconnect_user(user_id)
    api_initializer.database_handler.create_activity_audit_entry(
        ActivityAudit(
            activity_id=str(uuid.uuid4()),
            activity_type="account_deleted",
            user_id=str(user_id),
            title=f"{username} deleted their account",
            description="The person deleted their own account.",
            metadata_json=json.dumps({"user_id": str(user_id)}),
        )
    )
    return {"status_code": 200, "deleted": True}


@router.post("/recover", status_code=200)
async def recover_account_route(
    request: RecoverAccountRequest, background: BackgroundTasks
) -> dict:
    """Set a new password with a recovery code, a reset code from the server owner, or one sent by email.

    No sign-in is needed.

    Every device is signed out: refresh tokens and node sessions are revoked, and access tokens already handed out
    run out within minutes. After a reset code the answer carries a new set of recovery codes.
    """
    _validate_password_strength(request.new_password)
    database = api_initializer.database_handler
    users = api_initializer.user_manager
    user = _password_account(request.username)
    recovered = None
    if user is not None:
        recovered = await run_in_threadpool(
            account_recovery.recover,
            users,
            str(user.user_id),
            request.recovery_code,
            request.new_password,
        )
    if recovered is None:
        raise ApiError(
            ErrorCode.AUTH_RECOVERY_FAILED,
            message=f"Account recovery refused for {_for_log(request.username)}",
        )
    await api_initializer.websockets_manager.disconnect_user(str(user.user_id))
    notice = account_email.recovered_mail(database, str(user.user_id), user.username)
    if notice and mailer.configured(api_initializer.config):
        background.add_task(mailer.send, api_initializer.config, notice)
    record(
        database,
        "account_recovered",
        user.user_id,
        f"{user.username} set a new password with a "
        + {"reset": "reset code", "mail": "code sent by email"}.get(
            recovered.kind, "recovery code"
        ),
        target_user_id=str(user.user_id),
        target_username=user.username,
    )
    response = {
        "status_code": 200,
        "message": "Password updated. Sign in with the new one.",
        "recovery_codes_left": recovered.codes_left,
    }
    if recovered.recovery_codes:
        response["recovery_codes"] = recovered.recovery_codes
    return response


@router.get("/recovery-codes", status_code=200)
def recovery_codes_status_route(auth_token: str) -> dict:
    """How many of your recovery codes are unused. The codes themselves cannot be shown again."""
    user_id = get_current_user(auth_token)
    left, made = api_initializer.database_handler.count_recovery_codes(user_id)
    return {
        "status_code": 200,
        "recovery_codes_left": left,
        "created_at": made.isoformat() if made else None,
    }


@router.post("/recovery-codes", status_code=201)
async def new_recovery_codes_route(request: NewRecoveryCodesRequest) -> dict:
    """Replace your recovery codes. Your password is needed, so a stolen session cannot do this."""
    user_id = await run_in_threadpool(get_current_user, request.auth_token)
    if not await run_in_threadpool(
        api_initializer.user_manager.check_user_password,
        user_id=user_id,
        password=request.password,
    ):
        raise ApiError(ErrorCode.AUTH_RESET_PASSWORD_WRONG)
    codes = account_recovery.new_recovery_codes(
        api_initializer.database_handler, user_id
    )
    return {"status_code": 201, "recovery_codes": codes}


@router.post("/{target_user_id}/reset-code", status_code=201)
def issue_reset_code_route(target_user_id: str, request: IssueResetCodeRequest) -> dict:
    """Server owner only: a code, good once and for a day, with which this person can set a new password.

    Hand it to them yourself; the server cannot send it. It is written to the audit log, and they get a
    notification. It does not change their password, and stops working if they set one first.
    """
    owner_id = require_server_owner(request.auth_token)
    database = api_initializer.database_handler
    users = api_initializer.user_manager
    user = (
        database.get_user(user_id=target_user_id)
        if users.check_user(user_id=target_user_id)
        else None
    )
    if not account_recovery.can_recover(user, api_initializer.config):
        raise exceptions.HTTPException(
            status_code=404, detail="No account here with a password has that id."
        )
    if users.is_server_owner(user_id=target_user_id):
        raise exceptions.HTTPException(
            status_code=403,
            detail="An owner's password is reset from the server: pufferblow recover <username>.",
        )
    code, expires_at = account_recovery.issue_reset_code(
        database, target_user_id, issued_by=owner_id
    )
    record(
        database,
        "password_reset_code_issued",
        owner_id,
        f"Reset code issued for {user.username}",
        target_user_id=str(user.user_id),
        target_username=user.username,
    )
    return {
        "status_code": 201,
        "reset_code": code,
        "expires_at": expires_at.isoformat(),
    }


def _check_new_address(email: str, *, user_id: str | None = None) -> None:
    """Refuse an address the domain rules do not allow, or that another account has."""
    if not account_email.domain_allowed(api_initializer.config, email):
        raise ApiError(ErrorCode.AUTH_EMAIL_DOMAIN_REFUSED, details={"field": "email"})
    if account_email.is_taken(api_initializer.database_handler, email, user_id=user_id):
        raise ApiError(ErrorCode.AUTH_EMAIL_TAKEN, details={"field": "email"})


def _password_account(identifier: str):
    """The account (by username or verified address) that signs in here with a password, or ``None``."""
    username = _username_for(identifier)
    if not api_initializer.user_manager.check_username(username):
        return None
    user = api_initializer.database_handler.get_user(username=username)
    if account_recovery.can_recover(user, api_initializer.config):
        return user
    return None


def _require_mail() -> None:
    if not mailer.configured(api_initializer.config):
        raise ApiError(ErrorCode.AUTH_EMAIL_NOT_CONFIGURED)


@router.post("/recover/email", status_code=200)
def email_reset_code_route(
    request: EmailResetRequest, background: BackgroundTasks
) -> dict:
    """Send a password reset code to the account's verified address; use it at ``/recover`` within an hour.

    The answer is the same whether or not there is such an account or address.
    """
    _require_mail()
    user = _password_account(request.username)
    if user is not None:
        mail = account_email.reset_mail(
            api_initializer.database_handler, str(user.user_id), user.username
        )
        if mail:
            background.add_task(mailer.send, api_initializer.config, mail)
    return {
        "status_code": 200,
        "message": "If that account has a verified address, a code is on its way.",
    }


@router.post("/email", status_code=202)
def set_email_route(request: SetEmailRequest, background: BackgroundTasks) -> dict:
    """Set or change your email address, or (without ``email``) send the verification message again.

    Takes your username and password rather than a session, so it works before the address is verified. A verified
    address stays in use until the new one is verified.
    """
    _require_mail()
    user = _password_account(request.username)
    if user is None or not api_initializer.user_manager.check_user_password(
        user_id=str(user.user_id), password=request.password
    ):
        raise ApiError(ErrorCode.AUTH_INVALID_CREDENTIALS)
    database = api_initializer.database_handler
    if request.email is None:
        mail = account_email.resend(database, str(user.user_id), user.username)
    else:
        email = account_email.normalize(request.email)
        if email is None:
            raise ApiError(ErrorCode.AUTH_EMAIL_INVALID, details={"field": "email"})
        _check_new_address(email, user_id=str(user.user_id))
        try:
            mail = account_email.set_address(
                database, str(user.user_id), user.username, email
            )
        except IntegrityError as exc:
            raise ApiError(ErrorCode.AUTH_EMAIL_TAKEN) from exc
    if mail:
        background.add_task(mailer.send, api_initializer.config, mail)
    return {"status_code": 202, "message": "Check your email for the code."}


@router.post("/email/verify", status_code=200)
def verify_email_route(request: VerifyEmailRequest) -> dict:
    """Verify your address with the code sent to it."""
    user = _password_account(request.username)
    if user is None or not account_email.verify(
        api_initializer.database_handler,
        str(user.user_id),
        request.verification_code,
    ):
        raise ApiError(ErrorCode.AUTH_RECOVERY_FAILED)
    return {"status_code": 200, "message": "Email address verified."}


@router.get("/email", status_code=200)
def email_status_route(auth_token: str) -> dict:
    """Your own addresses. Nobody else can see them."""
    user_id = get_current_user(auth_token)
    verified, pending = account_email.addresses(
        api_initializer.database_handler, user_id
    )
    return {
        "status_code": 200,
        "email": verified,
        "pending_email": pending,
        "available": mailer.configured(api_initializer.config),
    }
