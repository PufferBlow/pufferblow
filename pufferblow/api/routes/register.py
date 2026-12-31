from fastapi import FastAPI

from pufferblow.api.routes.activitypub import router as activitypub_router
from pufferblow.api.routes.admin import router as admin_router
from pufferblow.api.routes.admin import set_api_initializer as set_admin_initializer
from pufferblow.api.routes.assets import router as assets_router
from pufferblow.api.routes.auth import router as decentralized_auth_router
from pufferblow.api.routes.bots import router as bots_router
from pufferblow.api.routes.channels import router as channels_router
from pufferblow.api.routes.community import router as community_router
from pufferblow.api.routes.core import router as core_router
from pufferblow.api.routes.dm_calls import router as dm_calls_router
from pufferblow.api.routes.federation_join import router as federation_join_router
from pufferblow.api.routes.federation_peers import router as federation_peers_router
from pufferblow.api.routes.followers import router as followers_router
from pufferblow.api.routes.friends import router as friends_router
from pufferblow.api.routes.identity_keys import router as identity_keys_router
from pufferblow.api.routes.internal_voice import router as internal_voice_router
from pufferblow.api.routes.messages import router as messages_router
from pufferblow.api.routes.moderation import router as moderation_router
from pufferblow.api.routes.notifications import router as notifications_router
from pufferblow.api.routes.ping import router as ping_router
from pufferblow.api.routes.server_access import router as server_access_router
from pufferblow.api.routes.stickers import router as stickers_router
from pufferblow.api.routes.storage import router as storage_router
from pufferblow.api.routes.storage import set_api_initializer as set_storage_initializer
from pufferblow.api.routes.storage_library import router as storage_library_router
from pufferblow.api.routes.system import router as system_router
from pufferblow.api.routes.users import router as users_router
from pufferblow.api.routes.voice import router as voice_router
from pufferblow.api.routes.websocket import router as websocket_router
from pufferblow.core.bootstrap import api_initializer


def register_routers(api: FastAPI) -> None:
    """
    Register modular route groups on the app instance.
    """
    set_admin_initializer(api_initializer)
    set_storage_initializer(api_initializer)

    api.include_router(core_router, tags=["core"])
    api.include_router(assets_router, tags=["assets"])
    api.include_router(bots_router, tags=["bots"])
    api.include_router(users_router, tags=["users"])
    api.include_router(channels_router, tags=["channels"])
    api.include_router(messages_router, tags=["messages"])
    api.include_router(moderation_router, tags=["moderation"])
    api.include_router(notifications_router, tags=["notifications"])
    api.include_router(friends_router, tags=["friends"])
    api.include_router(identity_keys_router, tags=["identity-keys"])
    api.include_router(federation_peers_router, tags=["federation"])
    api.include_router(federation_join_router, tags=["federation"])
    api.include_router(community_router, tags=["federation"])
    api.include_router(followers_router, tags=["federation"])
    api.include_router(server_access_router, tags=["server-access"])
    api.include_router(stickers_router, tags=["stickers"])
    api.include_router(storage_router, tags=["storage"])
    api.include_router(storage_library_router, tags=["storage"])
    api.include_router(admin_router, tags=["admin"])
    api.include_router(system_router, tags=["system"])
    api.include_router(decentralized_auth_router, tags=["decentralized-auth"])
    api.include_router(activitypub_router, tags=["activitypub"])
    api.include_router(websocket_router, tags=["websocket"])

    # New SFU voice control plane and internal callbacks
    api.include_router(voice_router, tags=["voice"])
    api.include_router(internal_voice_router, tags=["voice-internal"])
    api.include_router(dm_calls_router, tags=["dm-calls"])

    # Ping system (local, federated, instance)
    api.include_router(ping_router, tags=["ping"])
