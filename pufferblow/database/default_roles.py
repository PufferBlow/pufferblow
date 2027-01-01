"""The built-in privileges and roles, written into a new database."""

# category -> {privilege id: name shown to people}
PRIVILEGES = {
    "channel_management": {
        "create_channels": "Create Channels",
        "delete_channels": "Delete Channels",
        "edit_channels": "Edit Channels",
        "manage_channel_users": "Manage Channel Users",
        "view_private_channels": "View Private Channels",
    },
    "message_management": {
        "send_messages": "Send Messages",
        "delete_messages": "Delete Messages",
        "use_outside_stickers": "Use Stickers From Other Servers",
    },
    "server_management": {
        "manage_server_settings": "Manage Server Settings",
        "manage_server_privileges": "Manage Roles",
        "manage_storage": "Manage Storage",
        "view_server_stats": "View Server Stats",
        "manage_background_tasks": "Manage Background Tasks",
        "manage_stickers": "Manage Stickers",
    },
    "moderation": {
        "ban_users": "Ban Users",
        "mute_users": "Mute Users",
        "moderate_content": "Moderate Content",
        "view_audit_logs": "View Audit Logs",
        "manage_blocked_ips": "Manage Blocked IPs",
        "manage_invites": "Manage Invitation Codes",
        "manage_join_requests": "Manage Join Requests",
        "kick_users": "Kick Users",
    },
    "storage_management": {
        "upload_files": "Upload Files",
        "delete_files": "Delete Files",
        "view_files": "View Files",
    },
}

# role id -> (name shown to people, privilege ids)
ROLES = {
    # The owner holds every privilege.
    "owner": (
        "Server Owner",
        [privilege for group in PRIVILEGES.values() for privilege in group],
    ),
    "moderator": (
        "Moderator",
        [
            "create_channels",
            "edit_channels",
            "manage_channel_users",
            "send_messages",
            "delete_messages",
            "use_outside_stickers",
            "view_private_channels",
            "ban_users",
            "mute_users",
            "moderate_content",
            "upload_files",
            "manage_invites",
            "manage_join_requests",
            "kick_users",
        ],
    ),
    "user": (
        "Regular User",
        [
            "send_messages",
            "upload_files",
            "use_outside_stickers",
        ],
    ),
}
