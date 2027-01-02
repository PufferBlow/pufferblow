"""
ActivityPub and cross-instance DM routes.
"""

from __future__ import annotations

import base64
import json
from contextlib import contextmanager

import httpx
from fastapi import APIRouter, BackgroundTasks, Body, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from loguru import logger

from pufferblow.api.dependencies import ensure_user_not_timed_out, get_current_user
from pufferblow.api.routes.messages import (
    SEARCH_DEFAULT_LIMIT,
    SEARCH_DEFAULT_SCAN_LIMIT,
    SEARCH_MAX_LIMIT,
    SEARCH_MAX_QUERY_LENGTH,
    SEARCH_MIN_QUERY_LENGTH,
)
from pufferblow.api.schemas import (
    ActivityPubFollowRequest,
    DirectMessageForwardRequest,
    DirectMessageLoadQuery,
    DirectMessageReactionRequest,
    DirectMessageSendRequest,
)
from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.constants import VERSION
from pufferblow.core.errors import ApiError
from pufferblow.database.mixins.channel_org_mixin import MAX_PINS_PER_CHANNEL
from pufferblow.federation.activitypub.vocabulary import extended_context
from pufferblow.federation.peers import FederationRefused
from pufferblow.realtime.protocol.events import DM_SETTINGS_UPDATED, DomainEvent
from pufferblow.services.instance.join_policy import JoinPolicy
from pufferblow.services.messages.attachments import own_attachments
from pufferblow.services.messages.policy import message_policy
from pufferblow.services.messages.sealed import InvalidSealedMessage, check_sealed
from pufferblow.services.messages.search_filters import build_filters
from pufferblow.services.stickers.across_servers import hosts_in

router = APIRouter()


class ActivityJSONResponse(JSONResponse):
    """Mastodon and others refuse an ActivityPub document served as plain ``application/json``."""

    media_type = "application/activity+json"


def _request_base_url(request: Request) -> str:
    """The address to build ActivityPub identities and ids on: the instance's own, not the request's Host header.

    ``request`` is kept so the many callers need not change; what a request says its host is does not matter here,
    because what is built on it is stored and shown to other servers.
    """
    return api_initializer.activitypub_manager.canonical_base_url()


@router.get("/.well-known/nodeinfo", status_code=200)
def nodeinfo_discovery(request: Request):
    """NodeInfo discovery document — points probing peers at `/nodeinfo/2.0`.

    Many federated servers check this before trusting a peer at all, so its
    absence (not just a wrong answer) is itself a signal some crawlers act
    on. No auth, no per-request computation — just a pointer.
    """
    base_url = _request_base_url(request)
    return {
        "links": [
            {
                "rel": "http://nodeinfo.diaspora.software/ns/schema/2.0",
                "href": f"{base_url}/nodeinfo/2.0",
            }
        ]
    }


@router.get("/nodeinfo/2.0", status_code=200)
def nodeinfo_document():
    """NodeInfo 2.0 document. No config toggle for open registrations exists
    yet — signup is unconditionally open today, so that's what's reported.
    """
    total_users = api_initializer.database_handler.count_users()
    return {
        "version": "2.0",
        "software": {"name": "pufferblow", "version": VERSION},
        "protocols": ["activitypub"],
        "services": {"inbound": [], "outbound": []},
        # Only "open" lets a stranger sign up: "invite" needs a code and "request" needs approval.
        "openRegistrations": JoinPolicy(api_initializer.database_handler).mode()
        == "open",
        "usage": {"users": {"total": total_users}},
        "metadata": {},
    }


@router.get("/.well-known/webfinger", status_code=200)
def webfinger(resource: str, request: Request):
    """
    WebFinger endpoint for local ActivityPub actors.
    """
    if not resource.startswith("acct:"):
        raise HTTPException(status_code=400, detail="Unsupported resource format")

    value = resource[5:]
    if "@" not in value:
        raise HTTPException(status_code=400, detail="Invalid acct resource")

    username, domain = value.split("@", 1)
    base_url = _request_base_url(request)
    manager = api_initializer.activitypub_manager
    server_host = manager.canonical_base_url().split("://", 1)[-1]
    # Ours by name, or the address the question was sent to; never a lookup for someone else's.
    asked = domain.lower()
    if asked != request.url.netloc.lower() and not manager._is_local_host(asked):
        raise HTTPException(status_code=404, detail="Local actor not found")
    if manager.is_community_name(username):
        return manager.build_webfinger_response(
            username=username.lower(),
            domain=server_host,
            actor_uri=manager.community_actor().actor_uri,
        )
    if username.lower() == server_host.lower():
        actor = manager.instance_actor()
        return manager.build_webfinger_response(
            username=username, domain=server_host, actor_uri=actor.actor_uri
        )
    actor = api_initializer.activitypub_manager.ensure_local_actor_by_username(
        username=username, base_url=base_url
    )
    if actor is None:
        raise HTTPException(status_code=404, detail="Local actor not found")

    domain = request.url.hostname or ""
    response = api_initializer.activitypub_manager.build_webfinger_response(
        username=username, domain=domain, actor_uri=actor.actor_uri
    )
    return response


@router.get("/ap/actor", status_code=200, response_class=ActivityJSONResponse)
def get_instance_actor():
    """The server's own actor. Anyone may read it: its key is what signed fetches are checked against."""
    return api_initializer.activitypub_manager.build_instance_actor_document()


@router.get("/ap/actor/outbox", status_code=200, response_class=ActivityJSONResponse)
def get_instance_actor_outbox():
    outbox = api_initializer.activitypub_manager.instance_actor().outbox_uri
    return {
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": outbox,
        "type": "OrderedCollection",
        "totalItems": 0,
        "orderedItems": [],
    }


def _community():
    manager = api_initializer.activitypub_manager
    if not manager.community_is_served():
        raise HTTPException(status_code=404, detail="Not found")
    return manager


@router.get("/ap/community", status_code=200, response_class=ActivityJSONResponse)
def get_community_actor():
    return _community().build_community_document()


async def _member_collection(request: Request, kind: str, items: list[str]) -> dict:
    """Anyone sees how many; only a member's server sees who."""
    manager = api_initializer.activitypub_manager
    document = {
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": f"{manager.community_uri()}/{kind}",
        "type": "OrderedCollection",
        "totalItems": len(items),
    }
    query = f"?{request.url.query}" if request.url.query else ""
    if await manager.may_list_members(
        path=f"{request.url.path}{query}", headers=request.headers
    ):
        document["orderedItems"] = items
    return document


@router.get(
    "/ap/community/followers", status_code=200, response_class=ActivityJSONResponse
)
async def get_community_followers(request: Request):
    manager = _community()
    members = await run_in_threadpool(manager.community_member_uris)
    return await _member_collection(request, "followers", members)


@router.get(
    "/ap/community/moderators", status_code=200, response_class=ActivityJSONResponse
)
async def get_community_moderators(request: Request):
    manager = _community()
    moderators = await run_in_threadpool(manager.community_moderators)
    return await _member_collection(request, "moderators", moderators)


@router.get(
    "/ap/community/outbox", status_code=200, response_class=ActivityJSONResponse
)
def get_community_outbox():
    manager = _community()
    return {
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": f"{manager.community_uri()}/outbox",
        "type": "OrderedCollection",
        "totalItems": 0,
        "orderedItems": [],
    }


@router.post("/ap/community/inbox", status_code=202)
async def community_inbox(request: Request):
    manager = _community()
    payload = await _verify_and_parse_inbox_request(request)
    result = await _process_inbox(
        payload, _request_base_url(request), manager.community_uri()
    )
    return {"status_code": 202, "message": "Activity accepted", "result": result}


@router.get("/ap/users/{user_id}", status_code=200, response_class=ActivityJSONResponse)
def get_actor_document(user_id: str, request: Request):
    """
    ActivityPub actor endpoint for local users.
    """
    base_url = _request_base_url(request)
    try:
        actor = api_initializer.activitypub_manager.ensure_local_actor(
            user_id=user_id, base_url=base_url
        )
    except Exception:
        raise HTTPException(status_code=404, detail="Local actor not found")

    return api_initializer.activitypub_manager.build_actor_document(actor=actor)


@router.get("/ap/users/{user_id}/keys", status_code=200)
def get_actor_device_keys(user_id: str, request: Request):
    """The public keys of a local person's devices, which direct messages to them are encrypted for.

    Open to anyone, like the actor itself: the first message to someone has to be encrypted too, before the two servers
    know each other.
    """
    manager = api_initializer.activitypub_manager
    try:
        manager.ensure_local_actor(user_id=user_id, base_url=_request_base_url(request))
    except Exception:
        raise HTTPException(status_code=404, detail="Local actor not found")
    return {"keys": manager.device_keys(user_id)}


@router.get(
    "/ap/users/{user_id}/outbox", status_code=200, response_class=ActivityJSONResponse
)
def get_actor_outbox(user_id: str, request: Request, page: int = 1, limit: int = 20):
    """
    ActivityPub outbox for a local actor.

    Anyone can read it, and Pufferblow publishes no public activities: everything it sends is addressed to particular
    people. So the collection is always empty. The record of what was sent stays in the database.
    """
    if page < 1:
        raise HTTPException(status_code=400, detail="page must be >= 1")
    if limit < 1 or limit > 100:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 100")

    base_url = _request_base_url(request)
    try:
        actor = api_initializer.activitypub_manager.ensure_local_actor(
            user_id=user_id, base_url=base_url
        )
    except Exception:
        raise HTTPException(status_code=404, detail="Local actor not found")

    return _ordered_collection_or_page(
        collection_uri=actor.outbox_uri,
        items=[],
        request=request,
        page=page,
        limit=limit,
    )


def _ordered_collection_or_page(
    *, collection_uri: str, items: list[str], request: Request, page: int, limit: int
) -> dict:
    """Shared OrderedCollection/OrderedCollectionPage builder for followers/following.

    ``items`` is the full (already-fetched) list of remote actor URIs — these
    collections aren't expected to be large enough to need DB-level paging
    the way the outbox does, so this paginates in memory over one query.
    """
    if "page" not in request.query_params:
        total = len(items)
        return {
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": collection_uri,
            "type": "OrderedCollection",
            "totalItems": total,
            "first": f"{collection_uri}?page=1&limit={limit}",
        }

    start = (page - 1) * limit
    page_items = items[start : start + limit]
    page_doc = {
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": f"{collection_uri}?page={page}&limit={limit}",
        "type": "OrderedCollectionPage",
        "partOf": collection_uri,
        "orderedItems": page_items,
    }
    if start + limit < len(items):
        page_doc["next"] = f"{collection_uri}?page={page + 1}&limit={limit}"
    return page_doc


@router.get(
    "/ap/users/{user_id}/followers",
    status_code=200,
    response_class=ActivityJSONResponse,
)
def get_actor_followers(user_id: str, request: Request, page: int = 1, limit: int = 20):
    """ActivityPub followers collection for a local actor."""
    if page < 1:
        raise HTTPException(status_code=400, detail="page must be >= 1")
    if limit < 1 or limit > 100:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 100")

    base_url = _request_base_url(request)
    try:
        actor = api_initializer.activitypub_manager.ensure_local_actor(
            user_id=user_id, base_url=base_url
        )
    except Exception:
        raise HTTPException(status_code=404, detail="Local actor not found")

    rows = api_initializer.database_handler.list_activitypub_followers(
        local_actor_uri=actor.actor_uri
    )
    items = [row.remote_actor_uri for row in rows]
    return _ordered_collection_or_page(
        collection_uri=f"{actor.actor_uri}/followers",
        items=items,
        request=request,
        page=page,
        limit=limit,
    )


@router.get(
    "/ap/users/{user_id}/following",
    status_code=200,
    response_class=ActivityJSONResponse,
)
def get_actor_following(user_id: str, request: Request, page: int = 1, limit: int = 20):
    """ActivityPub following collection for a local actor."""
    if page < 1:
        raise HTTPException(status_code=400, detail="page must be >= 1")
    if limit < 1 or limit > 100:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 100")

    base_url = _request_base_url(request)
    try:
        actor = api_initializer.activitypub_manager.ensure_local_actor(
            user_id=user_id, base_url=base_url
        )
    except Exception:
        raise HTTPException(status_code=404, detail="Local actor not found")

    rows = api_initializer.database_handler.list_activitypub_following(
        local_actor_uri=actor.actor_uri
    )
    items = [row.remote_actor_uri for row in rows]
    return _ordered_collection_or_page(
        collection_uri=f"{actor.actor_uri}/following",
        items=items,
        request=request,
        page=page,
        limit=limit,
    )


async def _verify_and_parse_inbox_request(request: Request) -> dict:
    """Read the raw body, verify its HTTP Signature, then parse it as JSON.

    Raw bytes are read first (and parsed from, not re-serialized) because
    the `Digest` check must hash exactly what the sender hashed — a
    reparse-then-`json.dumps()` round trip can reorder keys or change
    whitespace and silently break verification.

    Raises `HTTPException(401)` on a bad/missing signature. The response
    never says which part failed — same posture as the rest of this
    codebase's auth errors.
    """
    raw_body = await request.body()
    try:
        payload = json.loads(raw_body)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Activity must be a JSON object")

    claimed_actor_uri = str(payload.get("actor", "")).strip()
    if not claimed_actor_uri:
        raise HTTPException(status_code=400, detail="Activity must include 'actor'")

    path = request.url.path
    if request.url.query:
        path = f"{path}?{request.url.query}"

    try:
        await api_initializer.activitypub_manager.verify_inbox_signature(
            method=request.method,
            path=path,
            headers=request.headers,
            raw_body=raw_body,
            claimed_actor_uri=claimed_actor_uri,
            self_delete=payload.get("type") == "Delete"
            and claimed_actor_uri
            in (
                payload.get("object"),
                getattr(payload.get("object"), "get", lambda _: None)("id"),
            ),
        )
    except ValueError as exc:
        logger.warning(f"ActivityPub inbox signature rejected: {exc}")
        raise HTTPException(status_code=401, detail="Signature verification failed")

    return payload


async def _process_inbox(
    payload: dict, base_url: str, target_actor_uri: str | None
) -> dict:
    """Hand a verified activity to the manager; a peer this instance does not federate with gets a 403."""
    try:
        return await api_initializer.activitypub_manager.process_inbox_activity(
            activity=payload, base_url=base_url, target_actor_uri=target_actor_uri
        )
    except FederationRefused as exc:
        raise HTTPException(
            status_code=403, detail=f"{exc.host} is not federating with this instance"
        )


async def _serve_published(request: Request, lookup, kind: str, item_id: str):
    """Something this server sent, for someone it was sent to. To anyone else it does not exist."""
    base_url = _request_base_url(request)
    manager = api_initializer.activitypub_manager
    found = await run_in_threadpool(lookup, f"{base_url}/ap/{kind}/{item_id}", base_url)
    if found is not None:
        document, readers = found
        query = f"?{request.url.query}" if request.url.query else ""
        try:
            await manager.verify_fetch_signature(
                path=f"{request.url.path}{query}",
                headers=request.headers,
                readers=readers,
            )
        except ValueError as exc:
            logger.debug(f"Refused a fetch of {kind}/{item_id}: {exc}")
        else:
            document.setdefault("@context", extended_context())
            return ActivityJSONResponse(document)
    raise HTTPException(status_code=404, detail="Not found")


@router.get("/ap/blocklist", status_code=200)
async def get_blocklist(request: Request):
    """The instances blocked here and why, for whoever the owner shares it with.

    Anyone else gets the same answer as from an instance that shares nothing.
    """
    database = api_initializer.database_handler
    sharing = await run_in_threadpool(database.get_blocklist_sharing)
    if sharing == "federating":
        query = f"?{request.url.query}" if request.url.query else ""
        try:
            await api_initializer.activitypub_manager.verify_peer_signature(
                path=f"{request.url.path}{query}", headers=request.headers
            )
        except ValueError as exc:
            logger.debug(f"Refused to show the block list: {exc}")
            sharing = "private"
    if sharing == "private":
        raise HTTPException(status_code=404, detail="Not found")
    return {"blocks": await run_in_threadpool(database.shared_blocklist)}


@router.get("/ap/stickers", status_code=200)
async def get_stickers_taken(request: Request, servers: str):
    """Which servers' stickers are shown here, for a server about to send one in a direct message.

    Only for servers this one federates with. It says which, not why, and is not told who is asking or for whom.
    """
    query = f"?{request.url.query}" if request.url.query else ""
    try:
        await api_initializer.activitypub_manager.verify_peer_signature(
            path=f"{request.url.path}{query}", headers=request.headers
        )
    except ValueError as exc:
        logger.debug(f"Refused to say which stickers are taken: {exc}")
        raise HTTPException(status_code=404, detail="Not found") from exc
    return {
        "servers": await run_in_threadpool(
            api_initializer.outside_stickers.taken, hosts_in(servers)
        )
    }


@router.get("/ap/objects/{object_id}", status_code=200)
async def get_object(object_id: str, request: Request):
    lookup = api_initializer.activitypub_manager.published_object
    return await _serve_published(request, lookup, "objects", object_id)


@router.get("/ap/activities/{activity_id}", status_code=200)
async def get_activity(activity_id: str, request: Request):
    lookup = api_initializer.activitypub_manager.published_activity
    return await _serve_published(request, lookup, "activities", activity_id)


@router.post("/ap/users/{user_id}/inbox", status_code=202)
async def actor_inbox(user_id: str, request: Request):
    """
    Actor-specific inbox endpoint.
    """
    base_url = _request_base_url(request)
    try:
        actor = api_initializer.activitypub_manager.ensure_local_actor(
            user_id=user_id, base_url=base_url
        )
    except Exception:
        raise HTTPException(status_code=404, detail="Local actor not found")

    payload = await _verify_and_parse_inbox_request(request)
    result = await _process_inbox(payload, base_url, actor.actor_uri)
    return {"status_code": 202, "message": "Activity accepted", "result": result}


@router.post("/ap/inbox", status_code=202)
async def shared_inbox(request: Request):
    """
    Shared inbox endpoint for federated delivery.
    """
    base_url = _request_base_url(request)
    payload = await _verify_and_parse_inbox_request(request)
    result = await _process_inbox(payload, base_url, None)
    return {"status_code": 202, "message": "Activity accepted", "result": result}


@router.post("/api/v1/federation/follow", status_code=200)
async def follow_remote_actor(request_body: ActivityPubFollowRequest, request: Request):
    """
    Follow a remote ActivityPub account from a local user.
    """
    user_id = await run_in_threadpool(get_current_user, request_body.auth_token)
    base_url = _request_base_url(request)
    try:
        result = await api_initializer.activitypub_manager.send_follow(
            local_user_id=user_id,
            remote_handle=request_body.remote_handle,
            base_url=base_url,
        )
    except Exception as exc:
        logger.error(f"Federation follow failed: {str(exc)}")
        raise HTTPException(status_code=400, detail=str(exc))

    return {
        "status_code": 200,
        "message": "Follow activity queued",
        "result": result,
    }


@router.post("/api/v1/federation/unfollow", status_code=200)
async def unfollow_remote_actor(
    request_body: ActivityPubFollowRequest, request: Request
):
    """
    Unfollow a remote ActivityPub account from a local user — sends
    Undo(Follow) and drops the local follow row.
    """
    user_id = await run_in_threadpool(get_current_user, request_body.auth_token)
    base_url = _request_base_url(request)
    try:
        result = await api_initializer.activitypub_manager.send_undo_follow(
            local_user_id=user_id,
            remote_handle=request_body.remote_handle,
            base_url=base_url,
        )
    except Exception as exc:
        logger.error(f"Federation unfollow failed: {str(exc)}")
        raise HTTPException(status_code=400, detail=str(exc))

    return {
        "status_code": 200,
        "message": "Undo(Follow) activity delivered",
        "result": result,
    }


def _their_server_failed(exc: httpx.HTTPError) -> HTTPException:
    """The other person's server did not answer properly. Nothing is wrong with the request, so trying again may work."""
    logger.warning(f"Could not look up a DM peer on their server: {exc!r}")
    return HTTPException(
        status_code=502,
        detail="Their server can't be reached right now. Try again in a moment.",
    )


async def _require_stickers_in_dm(
    auth_token: str, peer: str, attachments: list, outside: str = ""
) -> None:
    """Raise unless the rules here and on the other person's server let these stickers be sent to them."""
    principal = await run_in_threadpool(
        api_initializer.user_principal_resolver.resolve, auth_token
    )
    with dm_peer_errors():
        await api_initializer.outside_stickers.require_in_dm(
            principal, peer, attachments, outside
        )


@contextmanager
def dm_peer_errors():
    """Answers for what can go wrong while finding the other person of a direct message."""
    try:
        yield
    except (ApiError, HTTPException):
        raise
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise _their_server_failed(exc) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _sealed(encrypted: dict | None) -> dict | None:
    """The encrypted message of a request, or 400 when it is not one."""
    if encrypted is None:
        return None
    try:
        return check_sealed(encrypted)
    except InvalidSealedMessage as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _own_files(user_id: str, items: list, *, sealed: bool) -> list[dict]:
    """The files a request names, each uploaded by this person, within the limits."""
    _, max_total_mb = message_policy(
        api_initializer.database_handler,
        api_initializer.storage_manager,
        api_initializer.config,
    )()
    return own_attachments(
        user_id,
        items,
        base_url=api_initializer.activitypub_manager.canonical_base_url(),
        max_total_mb=max_total_mb,
        sealed=sealed,
    )


@router.get("/api/v1/dms/keys", status_code=200)
async def get_dm_device_keys(auth_token: str, peer: str):
    """The keys to encrypt a direct message to ``peer`` for: their devices' and the sender's own.

    An app checks each key's signature and remembers the ones it has seen; this server, or theirs, could name a key that
    is not that person's.
    """
    user_id = await run_in_threadpool(get_current_user, auth_token)
    with dm_peer_errors():
        keys = await api_initializer.activitypub_manager.dm_device_keys(user_id, peer)
    return {"status_code": 200, **keys}


@router.post("/api/v1/dms/send", status_code=201)
async def send_direct_message(request_body: DirectMessageSendRequest, request: Request):
    """
    Send direct message to local or remote peer.

    The wire model carries three optional payload classes:

      * ``message`` — text body (markdown, may be empty).
      * ``attachments`` — files this user uploaded earlier via
        ``/api/v1/storage/upload``, at most ``MAX_DM_ATTACHMENTS`` and within
        the instance's combined size limit.
      * ``sticker_ids`` — list of sticker IDs from the instance
        library. Resolved server-side and merged into the
        attachment URL list. Remote peers see the resulting URL
        as a normal media attachment; the local renderer
        recognises sticker URLs (via the cached sticker library
        keyed on URL) and routes them through the inline
        StickerRenderer.

    At least one of the three must be non-empty.

    With ``encrypted`` the text is inside it and ``message`` is ignored; the files were encrypted before they were
    uploaded.
    """
    sealed = _sealed(request_body.encrypted)
    user_id = await run_in_threadpool(get_current_user, request_body.auth_token)
    await run_in_threadpool(ensure_user_not_timed_out, user_id, "send messages")
    base_url = _request_base_url(request)

    outside = (
        (request_body.outside_sticker_server, request_body.outside_sticker_pass)
        if request_body.outside_sticker_server and request_body.outside_sticker_pass
        else None
    )

    # Validate "at least one of body / attachments / stickers".
    if (
        not (request_body.message or "").strip()
        and not request_body.attachments
        and not request_body.sticker_ids
        and not outside
        and not sealed
    ):
        raise HTTPException(
            status_code=400,
            detail="Either a message, attachments, or stickers must be provided.",
        )

    merged_attachments = await run_in_threadpool(
        _own_files, user_id, request_body.attachments, sealed=sealed is not None
    )

    if request_body.sticker_ids and api_initializer.stickers_manager is not None:
        for sid in request_body.sticker_ids:
            sticker_row = api_initializer.database_handler.get_sticker_by_id(sid)
            if sticker_row is None or not sticker_row.is_active:
                raise HTTPException(
                    status_code=400,
                    detail=f"Sticker '{sid}' isn't available.",
                )
            # Stickers carry the same typed shape as other
            # attachments — `type: "sticker"` is what the client
            # renderer keys off to use the inline sticker bubble
            # instead of the generic image bubble.
            merged_attachments.append(
                {
                    "url": sticker_row.sticker_url,
                    "filename": sticker_row.filename,
                    "type": "sticker",
                    "size": 0,
                    "sticker_id": sticker_row.sticker_id,
                    "display_name": sticker_row.display_name,
                    "alias": sticker_row.alias,
                }
            )

    await _require_stickers_in_dm(
        request_body.auth_token,
        request_body.peer,
        merged_attachments,
        outside[0] if outside else "",
    )
    if outside:
        merged_attachments.append(
            await api_initializer.outside_stickers.redeem(user_id, *outside)
        )

    try:
        result = await api_initializer.activitypub_manager.send_direct_message(
            local_user_id=user_id,
            peer=request_body.peer,
            message=request_body.message,
            base_url=base_url,
            sent_at=request_body.sent_at,
            attachments=merged_attachments,
            reply_to_message_id=request_body.reply_to_message_id,
            nonce=request_body.nonce,
            encrypted=sealed,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise _their_server_failed(exc) from exc
    except Exception as exc:
        logger.error(f"Direct message send failed: {str(exc)}")
        raise HTTPException(status_code=400, detail=str(exc))

    return {
        "status_code": 201,
        "message": "Direct message sent",
        "result": result,
    }


@router.post("/api/v1/messages/{message_id}/forward", status_code=201)
async def forward_message(
    message_id: str,
    request: Request,
    request_body: DirectMessageForwardRequest = Body(...),
):
    """Forward an existing message (channel or DM) into a DM with `peer`.

    Authorization happens here, before `ActivityPubManager.forward_message`
    does anything — a channel message needs channel access (reuses the
    same `Authorizer` the channel routes use), a DM message needs the
    caller to be a participant in its conversation (reuses the DM
    reaction/edit check in `ActivityPubManager.user_can_access_dm_message`).
    """
    sealed = _sealed(request_body.encrypted)
    user_id = await run_in_threadpool(get_current_user, request_body.auth_token)
    await run_in_threadpool(ensure_user_not_timed_out, user_id, "send messages")
    base_url = _request_base_url(request)

    row = api_initializer.database_handler.get_message_by_id(message_id=message_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Message not found")

    if row.channel_id:
        principal = api_initializer.user_principal_resolver.resolve(
            request_body.auth_token
        )
        try:
            api_initializer.authorizer.require_channel_access(principal, row.channel_id)
        except ApiError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
    elif row.conversation_id:
        if not api_initializer.activitypub_manager.user_can_access_dm_message(
            user_id, row, base_url
        ):
            raise HTTPException(
                status_code=403, detail="Not a participant in this conversation"
            )
    else:
        raise HTTPException(
            status_code=400,
            detail="Message has no channel or conversation to forward from",
        )

    attachments = row.attachments or []
    remade = request_body.message is not None or sealed is not None
    if remade:
        # Made again by the sender's app, which has uploaded the files again too. Stickers are never encrypted, so
        # those of the original go along as they are.
        stickers = [
            item
            for item in attachments
            if isinstance(item, dict) and item.get("type") == "sticker"
        ]
        attachments = stickers + await run_in_threadpool(
            _own_files, user_id, request_body.attachments, sealed=sealed is not None
        )
    elif row.encrypted:
        raise HTTPException(
            status_code=400,
            detail="That message is end-to-end encrypted, so only an up-to-date app can forward it.",
        )

    if request_body.channel_id:
        # Into a channel of this instance: the same text and attachments, posted as the caller
        # (who must be allowed to send there) and marked as forwarded.
        plaintext = (
            request_body.message or ""
            if remade
            else api_initializer.messages_manager.decrypt_message(
                user_id=str(row.sender_id),
                message_id=row.message_id,
                encrypted_message=base64.b64decode(row.hashed_message),
            )
        )
        principal = api_initializer.user_principal_resolver.resolve(
            request_body.auth_token
        )
        outcome = api_initializer.message_service.create(
            principal,
            request_body.channel_id,
            plaintext,
            attachments=attachments,
            forwarded_from_message_id=row.message_id,
        )
        await api_initializer.event_publisher.publish_all(outcome.events)
        message_dict = outcome.value["raw"]
        return {
            "status_code": 201,
            "message": "Message forwarded",
            "result": {
                "channel_id": request_body.channel_id,
                "message_id": message_dict["message_id"],
            },
        }

    await _require_stickers_in_dm(
        request_body.auth_token, request_body.peer, attachments
    )
    try:
        result = await api_initializer.activitypub_manager.forward_message(
            local_user_id=user_id,
            source_message=row,
            peer=request_body.peer,
            base_url=base_url,
            message=request_body.message,
            attachments=attachments,
            encrypted=sealed,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise _their_server_failed(exc) from exc
    except Exception as exc:
        logger.error(f"Message forward failed: {str(exc)}")
        raise HTTPException(status_code=400, detail=str(exc))

    return {"status_code": 201, "message": "Message forwarded", "result": result}


@router.post("/api/v1/dms/messages/{message_id}/reactions", status_code=201)
async def add_dm_message_reaction(
    message_id: str,
    request: Request,
    request_body: DirectMessageReactionRequest = Body(...),
):
    """Add a reaction emoji to a DM message.

    Mirrors the channel reaction route's idempotency contract: re-applying
    the same emoji is a no-op (200, `already_present: true`).
    """
    user_id = await run_in_threadpool(get_current_user, request_body.auth_token)
    await run_in_threadpool(ensure_user_not_timed_out, user_id, "react to messages")
    base_url = _request_base_url(request)
    try:
        result = await api_initializer.activitypub_manager.add_dm_reaction(
            local_user_id=user_id,
            message_id=message_id,
            emoji=request_body.emoji,
            base_url=base_url,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    return {
        "status_code": 201 if result["changed"] else 200,
        "already_present": not result["changed"],
        "message_id": message_id,
        "emoji": result["emoji"],
        "reactions": result["reactions"],
    }


@router.delete("/api/v1/dms/messages/{message_id}/reactions", status_code=200)
async def remove_dm_message_reaction(
    message_id: str, request: Request, auth_token: str, emoji: str
):
    """Remove a reaction emoji the viewer applied to a DM message.

    Idempotent: removing a reaction the viewer never applied returns 200
    with `already_absent: true`.
    """
    user_id = await run_in_threadpool(get_current_user, auth_token)
    base_url = _request_base_url(request)
    try:
        result = await api_initializer.activitypub_manager.remove_dm_reaction(
            local_user_id=user_id, message_id=message_id, emoji=emoji, base_url=base_url
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    return {
        "status_code": 200,
        "already_absent": not result["changed"],
        "message_id": message_id,
        "emoji": result["emoji"],
        "reactions": result["reactions"],
    }


@router.get("/api/v1/dms/messages", status_code=200)
async def load_direct_messages(
    request: Request, query: DirectMessageLoadQuery = Depends()
):
    """
    Load direct message conversation with local or remote peer.
    """
    user_id = await run_in_threadpool(get_current_user, query.auth_token)
    base_url = _request_base_url(request)

    try:
        result = await api_initializer.activitypub_manager.load_direct_messages(
            viewer_user_id=user_id,
            peer=query.peer,
            base_url=base_url,
            page=query.page,
            messages_per_page=query.messages_per_page,
        )
    except Exception as exc:
        logger.error(f"Direct message load failed: {str(exc)}")
        raise HTTPException(status_code=400, detail=str(exc))

    return {
        "status_code": 200,
        "conversation_id": result["conversation_id"],
        "peer_actor_uri": result["peer_actor_uri"],
        "messages": result["messages"],
    }


@router.patch("/api/v1/dms/messages/{message_id}", status_code=200)
async def edit_direct_message(
    message_id: str,
    request: Request,
    auth_token: str = Body(..., embed=True),
    message: str = Body("", embed=True),
    encrypted: dict | None = Body(None, embed=True),
):
    """Edit a DM message's body.

    Same constraints as the channel edit route — only the original
    sender may edit, edit metadata is bumped server-side, body is
    re-encrypted through the existing pipeline. If the peer is remote,
    federates the edit as an ActivityPub Update(Note) after the local edit
    succeeds; a federation hiccup here is logged but never fails the
    request — the local edit already happened and is the source of truth.

    The edit of an encrypted message is given in ``encrypted`` instead.
    """
    sealed = _sealed(encrypted)
    cleaned = (message or "").strip()
    if not cleaned and not sealed:
        raise HTTPException(status_code=400, detail="Edited message cannot be empty.")
    user_id = await run_in_threadpool(get_current_user, auth_token)
    await run_in_threadpool(ensure_user_not_timed_out, user_id, "edit messages")
    row = await run_in_threadpool(
        api_initializer.database_handler.get_message_by_id, message_id
    )
    if row is None or not row.conversation_id:
        raise HTTPException(status_code=404, detail="Message not found.")
    if sealed and sealed["conversation"] != row.conversation_id:
        raise HTTPException(
            status_code=400,
            detail="That message was encrypted for another conversation.",
        )
    try:
        api_initializer.activitypub_manager.require_may_write(
            row.conversation_id, user_id
        )
        result = api_initializer.messages_manager.edit_message(
            message_id=message_id,
            editor_user_id=user_id,
            new_body=cleaned,
            encrypted=sealed,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    try:
        await api_initializer.activitypub_manager.send_update(
            local_user_id=user_id,
            message_id=message_id,
            new_content=result["message"],
            base_url=_request_base_url(request),
        )
    except Exception as exc:
        logger.warning(f"Federation Update for DM edit failed: {exc}")

    await api_initializer.activitypub_manager.notify_local_dm_peer(
        local_user_id=user_id,
        message_id=message_id,
        payload={
            "type": "message_edited",
            "message": result["message"],
            "encrypted": result["encrypted"],
            "edit_count": result["edit_count"],
            "last_edited_at": result["last_edited_at"],
        },
        base_url=_request_base_url(request),
    )

    return {
        "status_code": 200,
        "message_id": result["message_id"],
        "message": result["message"],
        "encrypted": result["encrypted"],
        "edit_count": result["edit_count"],
        "last_edited_at": result["last_edited_at"],
    }


@router.delete("/api/v1/dms/messages/{message_id}", status_code=200)
async def delete_direct_message(message_id: str, request: Request, auth_token: str):
    """Delete a DM message.

    Only the original sender may delete their own DM — there's no
    moderator-override concept for a private 1:1 conversation the way
    there is for channel messages. Federates as an ActivityPub Delete
    *before* removing the local row (needs the row's conversation_id to
    resolve the peer); a federation hiccup is logged but never blocks the
    local delete.
    """
    user_id = await run_in_threadpool(get_current_user, auth_token)
    row = api_initializer.database_handler.get_message_by_id(message_id=message_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Message not found")
    if str(row.sender_id) != str(user_id):
        raise HTTPException(
            status_code=403, detail="Only the original sender can delete this message."
        )

    try:
        await api_initializer.activitypub_manager.send_delete(
            local_user_id=user_id,
            message_id=message_id,
            base_url=_request_base_url(request),
        )
    except Exception as exc:
        logger.warning(f"Federation Delete for DM failed: {exc}")

    # Before the row goes: the peer is found through its conversation.
    await api_initializer.activitypub_manager.notify_local_dm_peer(
        local_user_id=user_id,
        message_id=message_id,
        payload={"type": "message_deleted"},
        base_url=_request_base_url(request),
    )

    api_initializer.messages_manager.delete_message(
        message_id=message_id, channel_id=row.channel_id
    )
    return {"status_code": 200, "message_id": message_id, "deleted": True}


@router.get("/api/v1/dms/conversations/{conversation_id}/settings", status_code=200)
def get_dm_conversation_settings(conversation_id: str, auth_token: str):
    """Read a conversation's per-conversation settings.

    Returns the row if present, or a defaulted shape (
    ``disappear_after_seconds = 86400``, the instance default)
    when the conversation hasn't been customised yet. Either way
    the client gets a consistent JSON shape to render.
    """
    _require_dm_member(get_current_user(auth_token), conversation_id)
    row = api_initializer.database_handler.get_dm_conversation_settings(
        conversation_id=conversation_id
    )
    if row is None:
        # No customised row yet — return the default-shape body so
        # the client doesn't need a separate "not set" branch.
        return {
            "status_code": 200,
            "settings": {
                "conversation_id": conversation_id,
                "disappear_after_seconds": 24 * 60 * 60,
                "is_default": True,
            },
        }
    payload = row.to_dict()
    payload["is_default"] = False
    return {"status_code": 200, "settings": payload}


@router.patch("/api/v1/dms/conversations/{conversation_id}/settings", status_code=200)
def update_dm_conversation_settings(
    conversation_id: str,
    background: BackgroundTasks,
    auth_token: str = Body(..., embed=True),
    disappear_after_seconds: int | None = Body(..., embed=True),
):
    """Update a conversation's disappearing-messages TTL.

    ``disappear_after_seconds=null`` turns the feature off — future
    messages in this conversation won't be auto-deleted. Any
    positive integer enables the feature with that interval. Zero
    is rejected because it would mean "delete on send." Either of the
    two people may change it, and the other one is told.
    """
    user_id = get_current_user(auth_token)
    _require_dm_member(user_id, conversation_id)
    if disappear_after_seconds is not None and disappear_after_seconds <= 0:
        raise HTTPException(
            status_code=400,
            detail="disappear_after_seconds must be null (never) or > 0.",
        )
    row = api_initializer.database_handler.upsert_dm_conversation_settings(
        conversation_id=conversation_id,
        disappear_after_seconds=disappear_after_seconds,
    )
    background.add_task(_tell_dm_members_about_settings, conversation_id)
    return {"status_code": 200, "settings": row.to_dict()}


async def _tell_dm_members_about_settings(conversation_id: str) -> None:
    """Both people's open windows read the settings again. Someone on another server has no socket here."""
    try:
        await api_initializer.event_publisher.publish_all(
            [
                DomainEvent(
                    name=DM_SETTINGS_UPDATED,
                    data={"conversation_id": conversation_id},
                    target_user_id=member,
                    sequenced=False,
                )
                for member in api_initializer.database_handler.dm_member_ids(
                    conversation_id
                )
            ]
        )
    except Exception:
        logger.exception("Could not announce a conversation's new settings")


@router.get("/api/v1/dms/conversations", status_code=200)
def list_dm_conversations(request: Request, auth_token: str):
    """List the viewer's DM conversations, most-recent-first.

    Powers the conversation-list sidebar on the client. Each entry
    carries enough hydrated data (peer identity, last message
    preview, last message timestamp, sender-is-me flag) for the UI
    to render the row without a per-conversation fetch.

    Federation-aware: peer info works for both local users and
    shadow rows (federated users we've cached). Conversations that
    can't be resolved to a peer (extremely rare — orphan rows) are
    skipped rather than returned half-hydrated.
    """
    user_id = get_current_user(auth_token)
    base_url = _request_base_url(request)

    try:
        conversations = api_initializer.activitypub_manager.list_dm_conversations(
            viewer_user_id=user_id,
            base_url=base_url,
        )
    except Exception as exc:
        logger.error(f"DM conversation list failed: {str(exc)}")
        raise HTTPException(status_code=400, detail=str(exc))

    return {
        "status_code": 200,
        "conversations": conversations,
    }


# ── search and pins inside a conversation ─────────────────────────


def _require_dm_member(user_id: str, conversation_id: str) -> None:
    """Only the two people in a conversation may search it or touch its pins; anyone else is told it is not there."""
    if not api_initializer.database_handler.is_dm_member(conversation_id, str(user_id)):
        raise HTTPException(status_code=404, detail="Conversation not found.")


@router.get("/api/v1/dms/conversations/{conversation_id}/search", status_code=200)
def search_direct_messages(
    conversation_id: str,
    auth_token: str,
    q: str = "",
    limit: int = SEARCH_DEFAULT_LIMIT,
    from_user_id: str | None = None,
    mentions: str | None = None,
    has: str | None = None,
    before: str | None = None,
    after: str | None = None,
    author_type: str | None = None,
):
    """Search one conversation, newest first.

    Messages that have every word of ``q`` (whole words, any case). With filters and no ``q``, the most recent
    messages are read, and ``truncated_scan`` says when the conversation held more than were.
    """
    query = (q or "").strip()
    try:
        filters = build_filters(
            from_user_id=from_user_id,
            mentions=mentions,
            has=has,
            before=before,
            after=after,
            author_type=author_type,
            mention_names=api_initializer.notifications_manager.mention_names,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not query and not filters.active:
        raise HTTPException(
            status_code=400, detail="Give a search text or at least one filter."
        )
    if query and len(query) < SEARCH_MIN_QUERY_LENGTH:
        raise HTTPException(
            status_code=400,
            detail=f"`q` must be at least {SEARCH_MIN_QUERY_LENGTH} characters.",
        )
    if len(query) > SEARCH_MAX_QUERY_LENGTH:
        raise HTTPException(
            status_code=400,
            detail=f"`q` exceeds the {SEARCH_MAX_QUERY_LENGTH}-character maximum.",
        )
    if limit < 1 or limit > SEARCH_MAX_LIMIT:
        raise HTTPException(
            status_code=400, detail=f"`limit` must be between 1 and {SEARCH_MAX_LIMIT}."
        )
    user_id = get_current_user(auth_token)
    _require_dm_member(user_id, conversation_id)
    matches, scanned, truncated = api_initializer.messages_manager.search_messages(
        channel_id=conversation_id,
        query=query,
        scan_limit=SEARCH_DEFAULT_SCAN_LIMIT,
        max_results=limit,
        viewer_user_id=user_id,
        conversation=True,
        filters=filters,
    )
    return {
        "status_code": 200,
        "messages": matches,
        "query": query,
        "scanned": scanned,
        "truncated_scan": truncated,
    }


@router.get("/api/v1/dms/conversations/{conversation_id}/pins", status_code=200)
def list_direct_message_pins(conversation_id: str, auth_token: str):
    """A conversation's pinned messages, newest pin first."""
    user_id = get_current_user(auth_token)
    _require_dm_member(user_id, conversation_id)
    rows = api_initializer.database_handler.list_pinned(conversation_id)
    hydrated = api_initializer.messages_manager._hydrate_messages(
        [(message, user) for message, user, _ in rows], viewer_user_id=user_id
    )
    pins = [{**message, **pin} for message, (_, _, pin) in zip(hydrated, rows)]
    return {"status_code": 200, "pins": pins, "limit": MAX_PINS_PER_CHANNEL}


async def _tell_dm_peer_about_pins(
    user_id: str, message_id: str, request: Request
) -> None:
    await api_initializer.activitypub_manager.notify_local_dm_peer(
        local_user_id=user_id,
        message_id=message_id,
        payload={"type": "pins_changed"},
        base_url=_request_base_url(request),
    )


@router.put(
    "/api/v1/dms/conversations/{conversation_id}/messages/{message_id}/pin",
    status_code=200,
)
async def pin_direct_message(
    conversation_id: str, message_id: str, request: Request, auth_token: str
):
    """Pin a message in a conversation. Either person may; it is idempotent and a conversation holds up to 50."""
    user_id = await run_in_threadpool(get_current_user, auth_token)
    _require_dm_member(user_id, conversation_id)
    message = api_initializer.database_handler.get_message_by_id(message_id)
    if message is None or str(message.conversation_id or "") != conversation_id:
        raise HTTPException(
            status_code=404, detail="That message is not in this conversation."
        )
    try:
        api_initializer.activitypub_manager.require_may_write(conversation_id, user_id)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    outcome = api_initializer.database_handler.pin_message(
        conversation_id, message_id, str(user_id)
    )
    if outcome == "full":
        raise HTTPException(
            status_code=409,
            detail=f"A conversation can have at most {MAX_PINS_PER_CHANNEL} pins. Unpin one first.",
        )
    if outcome == "pinned":
        await _tell_dm_peer_about_pins(user_id, message_id, request)
    return {"status_code": 200, "pinned": True, "already": outcome == "already"}


@router.delete(
    "/api/v1/dms/conversations/{conversation_id}/messages/{message_id}/pin",
    status_code=200,
)
async def unpin_direct_message(
    conversation_id: str, message_id: str, request: Request, auth_token: str
):
    """Unpin a message in a conversation (either person may). Idempotent."""
    user_id = await run_in_threadpool(get_current_user, auth_token)
    _require_dm_member(user_id, conversation_id)
    removed = api_initializer.database_handler.unpin_message(
        conversation_id, message_id
    )
    if removed:
        await _tell_dm_peer_about_pins(user_id, message_id, request)
    return {"status_code": 200, "pinned": False, "removed": removed}
