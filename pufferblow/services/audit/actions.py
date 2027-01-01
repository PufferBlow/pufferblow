"""The kinds of action the audit log knows, in the groups a reader can filter by."""

from __future__ import annotations

ACTION_GROUPS: dict[str, tuple[str, ...]] = {
    "people": (
        "user_banned",
        "user_unbanned",
        "user_timed_out",
        "user_timeout_cleared",
        "member_removed",
        "member_reinstated",
        "user_joined",
        "account_deleted",
        "account_recovered",
        "password_reset_code_issued",
        "user_report_submitted",
        "message_report_submitted",
        "report_resolved",
    ),
    "access": (
        "invite_created",
        "invite_revoked",
        "join_request_decided",
        "ip_blocked",
        "ip_unblocked",
        # Everything about joining was written under this one name before the kinds above existed.
        "join_access_changed",
    ),
    "roles": (
        "role_created",
        "role_updated",
        "role_deleted",
        "user_roles_updated",
    ),
    "channels": (
        "channel_created",
        "channel_updated",
        "channel_deleted",
        "channel_member_added",
        "channel_member_removed",
        "category_created",
        "category_updated",
        "category_deleted",
        "categories_reordered",
    ),
    "messages": ("message_deleted", "message_pinned", "message_unpinned"),
    "server": (
        "server_settings_updated",
        "server_avatar_updated",
        "server_banner_updated",
        "runtime_config_updated",
        "backup_config_updated",
        "background_task_run",
        "background_task_toggled",
        "file_deleted",
        "storage_cleaned",
        "storage_limit_changed",
        "bot_created",
        "bot_updated",
        "bot_token_replaced",
        "bot_revoked",
    ),
    "emoji": ("sticker_created", "sticker_updated", "sticker_deleted"),
    "federation": (
        "federation_mode_changed",
        "blocklist_sharing_changed",
        "blocks_adopted",
        "community_changed",
        "peer_added",
        "peer_status_changed",
        "peer_policy_changed",
        "peer_removed",
        "peers_imported",
        # The one name all of these were written under before.
        "federation_changed",
    ),
    "signins": ("user_signed_in", "logs_viewed"),
}

#: Nothing is changed by these and there are a great many of them, so they are only shown when asked for.
QUIET_GROUP = "signins"

GROUP_OF = {
    action: group for group, actions in ACTION_GROUPS.items() for action in actions
}


def group_of(action: str) -> str:
    """The group an action is filtered under; one this version has no name for counts as the server's."""
    return GROUP_OF.get(action, "server")
