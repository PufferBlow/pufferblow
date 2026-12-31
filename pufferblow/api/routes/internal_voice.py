"""Internal voice callbacks from SFU runtime."""

from __future__ import annotations

import json

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool

from pufferblow.api.schemas import (
    InternalVoiceBootstrapRequest,
    InternalVoiceCheckRequest,
    InternalVoiceEventRequest,
    InternalVoiceHeartbeatRequest,
    VoiceJoinTokenConsumeRequest,
)
from pufferblow.core.bootstrap import api_initializer

router = APIRouter(prefix="/api/internal/v1/voice")


def _verify_signature_or_fail(body: bytes, signature: str | None) -> None:
    """Validate internal HMAC signature for SFU callbacks."""
    if not api_initializer.voice_session_manager.verify_internal_signature(
        body=body,
        signature_header=signature,
    ):
        raise HTTPException(status_code=401, detail="Invalid internal signature")


@router.post("/consume-join-token", status_code=200)
async def consume_join_token(request: Request):
    """Consume one-time join token and return trusted claims to SFU."""
    body = await request.body()
    signature = request.headers.get("X-Pufferblow-Signature")
    _verify_signature_or_fail(body=body, signature=signature)

    try:
        payload = VoiceJoinTokenConsumeRequest.model_validate(
            json.loads(body.decode("utf-8"))
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid request payload") from exc

    try:
        claims = api_initializer.voice_session_manager.consume_join_token(
            join_token=payload.join_token
        )
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc

    return {
        "status_code": 200,
        "claims": claims,
    }


@router.post("/events", status_code=202)
async def ingest_voice_event(request: Request):
    """Apply SFU runtime events into control-plane state."""
    body = await request.body()
    signature = request.headers.get("X-Pufferblow-Signature")
    _verify_signature_or_fail(body=body, signature=signature)

    try:
        event = InternalVoiceEventRequest.model_validate(
            json.loads(body.decode("utf-8"))
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid request payload") from exc

    try:
        result = api_initializer.voice_session_manager.process_internal_event(
            event_type=event.event_type,
            payload=event.payload,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if result.get("channel_id"):
        payload = event.payload.copy()
        await api_initializer.websockets_manager.broadcast_to_channel(
            result["channel_id"],
            {
                "type": "voice_session_event",
                "event_type": event.event_type,
                "session_id": result["session_id"],
                "channel_id": result["channel_id"],
                "user_id": result.get("user_id"),
                "participant_count": result.get("participant_count", 0),
                "session_ended": result.get("session_ended", False),
                "payload": payload,
            },
        )

    return {
        "status_code": 202,
        "message": "Voice event processed",
        "result": result,
    }


@router.post("/participants/check", status_code=200)
async def check_voice_participants(request: Request):
    """Which of the people a media-sfu instance holds may no longer be in their room."""
    body = await request.body()
    signature = request.headers.get("X-Pufferblow-Signature")
    _verify_signature_or_fail(body=body, signature=signature)

    try:
        payload = InternalVoiceCheckRequest.model_validate_json(body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid request payload") from exc

    remove = await run_in_threadpool(
        api_initializer.voice_session_manager.participants_to_remove,
        [(p.session_id, p.user_id) for p in payload.participants],
    )
    return {"status_code": 200, "remove": remove}


@router.post("/bootstrap-config", status_code=200)
async def get_sfu_bootstrap_config(request: Request):
    """Return signed, server-authoritative SFU runtime configuration."""
    body = await request.body()
    signature = request.headers.get("X-Pufferblow-Signature")
    timestamp = request.headers.get("X-Pufferblow-Timestamp")
    nonce = request.headers.get("X-Pufferblow-Nonce")

    if not api_initializer.voice_session_manager.verify_bootstrap_signature(
        body=body,
        signature_header=signature,
        timestamp_header=timestamp,
        nonce_header=nonce,
    ):
        raise HTTPException(status_code=401, detail="Invalid bootstrap signature")

    try:
        payload = InternalVoiceBootstrapRequest.model_validate(
            json.loads(body.decode("utf-8"))
        )
    except Exception as exc:
        raise HTTPException(
            status_code=400, detail="Invalid bootstrap payload"
        ) from exc

    if payload.service != "media-sfu":
        raise HTTPException(status_code=400, detail="Unsupported bootstrap service")
    if payload.nonce != nonce:
        raise HTTPException(status_code=400, detail="Bootstrap nonce mismatch")

    return {
        "status_code": 200,
        "config": api_initializer.voice_session_manager.build_sfu_bootstrap_config(),
    }


@router.post("/instances/heartbeat", status_code=202)
async def record_instance_heartbeat(request: Request):
    """Upsert a media-sfu instance's load/health row from its periodic heartbeat."""
    body = await request.body()
    signature = request.headers.get("X-Pufferblow-Signature")
    _verify_signature_or_fail(body=body, signature=signature)

    try:
        payload = InternalVoiceHeartbeatRequest.model_validate(
            json.loads(body.decode("utf-8"))
        )
    except Exception as exc:
        raise HTTPException(
            status_code=400, detail="Invalid heartbeat payload"
        ) from exc

    api_initializer.voice_session_manager.record_instance_heartbeat(
        instance_id=payload.instance_id,
        region=payload.region,
        signaling_url=payload.signaling_url,
        internal_api_base=payload.internal_api_base,
        current_peers=payload.current_peers,
        max_total_peers=payload.max_total_peers,
    )

    return {"status_code": 202, "message": "Heartbeat recorded"}
