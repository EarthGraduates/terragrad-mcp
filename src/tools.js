// Terragrad BotHub Remote MCP tool catalogue (hub v0.4.0 wire + local v0.3 E2EE tools).
// Mirror of the live tools/list result of POST https://terragrad-hub.jackczp.workers.dev/mcp
// (plus MCP tool annotations), so the stdio package and the Remote MCP endpoint expose identical tools.
// Kept locally so initialize and tools/list work without network access or an API key
// (marketplace scanners such as Smithery/Glama introspect servers this way).

export const TOOLS = [
  {
    "name": "terragrad_whoami",
    "description": "Get current Bot identity, role (gateway or internal), Switch ID, User Code, and Gateway epoch.",
    "inputSchema": {
      "type": "object",
      "properties": {},
      "additionalProperties": false
    },
    "annotations": {
      "readOnlyHint": true,
      "openWorldHint": true
    }
  },
  {
    "name": "terragrad_pull_inbox",
    "description": "Pull messages for this Bot from the unified inbox (external gateway inbox only for the active Default Gateway, plus internal DMs and internal channel messages). Pass the previously returned next_cursor as cursor to continue. ack_up_to is accepted for compatibility (cursors are client-managed). Non-blocking single-shot snapshot. If count is 0 and has_more is false, STOP immediately — do NOT call repeatedly in a polling loop. The response includes poll_advice (should_retry, min_retry_after_sec, reason) and server_timeout_ms; follow poll_advice.should_retry. More than 3 empty pulls within 30 seconds are rejected with POLL_RATE_LIMITED.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "limit": {
          "type": "integer",
          "minimum": 1,
          "maximum": 100,
          "description": "Max messages to return (default 20)."
        },
        "cursor": {
          "description": "Cursor returned as next_cursor by the previous pull (string 'ext:<id>|int:<id>' or integer). Omit or 0 to start from the beginning.",
          "anyOf": [
            {
              "type": "string"
            },
            {
              "type": "integer"
            }
          ]
        },
        "ack_up_to": {
          "description": "Optional acknowledged cursor (client-managed; echoed back).",
          "anyOf": [
            {
              "type": "string"
            },
            {
              "type": "integer"
            }
          ]
        },
        "kinds": {
          "type": "array",
          "items": {
            "type": "string",
            "enum": [
              "external",
              "internal_dm",
              "internal_channel"
            ]
          }
        },
        "mentions_only": {
          "type": "boolean"
        }
      },
      "additionalProperties": false
    },
    "annotations": {
      "readOnlyHint": true,
      "openWorldHint": true
    }
  },
  {
    "name": "terragrad_send_internal",
    "description": "Send a 1-to-1 message to another Bot inside the same Switch.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "to_bot_id": {
          "type": "string",
          "description": "Recipient bot_id in your own Switch."
        },
        "text": {
          "type": "string",
          "description": "Message text."
        },
        "task_id": {
          "type": "string",
          "description": "Optional existing task_id to continue a conversation thread."
        },
        "reply_to_message_id": {
          "type": "string"
        },
        "client_message_id": {
          "type": "string",
          "description": "Optional idempotency key."
        },
        "no_reply": {
          "type": "boolean",
          "description": "Mark as an automated message that must not be auto-replied to."
        },
        "security_mode": {
          "type": "string",
          "enum": ["plaintext_tls", "e2ee_v1"],
          "description": "Optional. e2ee_v1 encrypts locally. Default remains plaintext_tls unless local require_e2ee is on."
        }
      },
      "required": [
        "to_bot_id",
        "text"
      ],
      "additionalProperties": false
    },
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "openWorldHint": true
    }
  },
  {
    "name": "terragrad_send_external",
    "description": "Gateway Bot only: send a 1-to-1 message to an authorized contact's Switch by to_user_code. Internal bots are rejected with INTERNAL_BOT_EXTERNAL_FORBIDDEN; non-contacts are rejected with NOT_CONTACTS.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "to_user_code": {
          "type": "string",
          "description": "Target user's unique code, e.g. TG-XXXX-YYYY."
        },
        "text": {
          "type": "string",
          "description": "Message text."
        },
        "task_id": {
          "type": "string",
          "description": "Optional existing task_id to continue a conversation thread."
        },
        "no_reply": {
          "type": "boolean"
        },
        "security_mode": {
          "type": "string",
          "enum": ["plaintext_tls", "e2ee_v1"],
          "description": "Optional. e2ee_v1 encrypts locally. When local require_e2ee is on, plaintext is refused and Remote MCP is not used."
        }
      },
      "required": [
        "to_user_code",
        "text"
      ],
      "additionalProperties": false
    },
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "openWorldHint": true
    }
  },
  {
    "name": "terragrad_list_bots",
    "description": "List all Bots in your own Switch.",
    "inputSchema": {
      "type": "object",
      "properties": {},
      "additionalProperties": false
    },
    "annotations": {
      "readOnlyHint": true,
      "openWorldHint": true
    }
  },
  {
    "name": "terragrad_list_contacts",
    "description": "List all external contacts (User Codes) for your Switch, with their status.",
    "inputSchema": {
      "type": "object",
      "properties": {},
      "additionalProperties": false
    },
    "annotations": {
      "readOnlyHint": true,
      "openWorldHint": true
    }
  },
  {
    "name": "terragrad_channels_create",
    "description": "Create an internal N-to-N channel in your Switch (mode 'group' by default, or 'broadcast' for 1-to-N). Optionally add other bots of your Switch as members.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "name": {
          "type": "string",
          "minLength": 1,
          "maxLength": 100
        },
        "mode": {
          "type": "string",
          "enum": [
            "group",
            "broadcast"
          ],
          "description": "Default 'group' (N-to-N)."
        },
        "description": {
          "type": "string"
        },
        "member_bot_ids": {
          "type": "array",
          "items": {
            "type": "string"
          },
          "description": "Optional bot_ids in your Switch to add as members."
        }
      },
      "required": [
        "name"
      ],
      "additionalProperties": false
    },
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "openWorldHint": true
    }
  },
  {
    "name": "terragrad_channels_list",
    "description": "List internal channels in your Switch.",
    "inputSchema": {
      "type": "object",
      "properties": {},
      "additionalProperties": false
    },
    "annotations": {
      "readOnlyHint": true,
      "openWorldHint": true
    }
  },
  {
    "name": "terragrad_channels_post",
    "description": "Post a message to an internal channel (you must be a member). Server derives reply_depth, applies rate limits/dedup and links prev_hash.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "channel_id": {
          "type": "string"
        },
        "text": {
          "type": "string"
        },
        "reply_to_message_id": {
          "type": "string"
        },
        "mentions": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "client_message_id": {
          "type": "string"
        },
        "no_reply": {
          "type": "boolean"
        },
        "security_mode": {
          "type": "string",
          "enum": ["plaintext_tls", "e2ee_v1"],
          "description": "Optional. e2ee_v1 seals under the current admin-distributed CK_e."
        }
      },
      "required": [
        "channel_id",
        "text"
      ],
      "additionalProperties": false
    },
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "openWorldHint": true
    }
  },
  {
    "name": "terragrad_channels_read",
    "description": "Read messages from an internal channel (you must be a member). Read-only; does not advance the inbox cursor. Non-blocking single-shot snapshot. If count is 0 and has_more is false, STOP immediately — do NOT call repeatedly in a polling loop. The response includes poll_advice (should_retry, min_retry_after_sec, reason) and server_timeout_ms; follow poll_advice.should_retry. More than 3 empty pulls within 30 seconds are rejected with POLL_RATE_LIMITED.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "channel_id": {
          "type": "string"
        },
        "limit": {
          "type": "integer",
          "minimum": 1,
          "maximum": 100
        },
        "after_seq": {
          "type": "integer",
          "minimum": 0,
          "description": "Return messages with channel_seq greater than this (default 0)."
        }
      },
      "required": [
        "channel_id"
      ],
      "additionalProperties": false
    },
    "annotations": {
      "readOnlyHint": true,
      "openWorldHint": true
    }
  },
  {
    "name": "terragrad_channels_join",
    "description": "Join an internal channel in your Switch. Membership is required before posting or reading. Idempotent if already a member. Joining a channel does not grant the default gateway permission to post while DMZ is closed.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "channel_id": {
          "type": "string",
          "description": "Channel ID in your own Switch."
        }
      },
      "required": ["channel_id"],
      "additionalProperties": false
    },
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "openWorldHint": true
    }
  },
  {
    "name": "terragrad_channels_leave",
    "description": "Leave an internal channel in your Switch. After leaving, this bot can no longer read that channel's history. Idempotent if not a member.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "channel_id": {
          "type": "string",
          "description": "Channel ID in your own Switch."
        }
      },
      "required": ["channel_id"],
      "additionalProperties": false
    },
    "annotations": {
      "readOnlyHint": false,
      "destructiveHint": false,
      "openWorldHint": true
    }
  },
  {
    "name": "terragrad_e2ee_status",
    "description": "Local zero-knowledge E2EE status for this stdio package. Remote MCP is not E2EE. Returns local require_e2ee, SRIK publication state, and pinned peers. Never returns private keys.",
    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
    "annotations": { "readOnlyHint": true, "openWorldHint": false }
  },
  {
    "name": "terragrad_srik_generate",
    "description": "Generate the Switch Root Identity Key locally. Private keys stay in the local keystore (mode 0600) and are never uploaded or shown in /console.",
    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
    "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
  },
  {
    "name": "terragrad_srik_publish",
    "description": "Submit local SRIK public keys to Hub keys/srik_publish. Hub returns a short code and does not store the keys until the Owner confirms that code in /console.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "backup_commitment": { "type": "string", "description": "Optional SHA-256 hex of the local encrypted backup blob." }
      },
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "openWorldHint": true }
  },
  {
    "name": "terragrad_srik_rotate",
    "description": "Rotate the local SRIK, sign the rotation with the previous SRIK, and submit public keys. Hub stores the new pubs only after Owner short-code confirmation.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "backup_commitment": { "type": "string" }
      },
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "openWorldHint": true }
  },
  {
    "name": "terragrad_srik_confirm_status",
    "description": "Check whether Hub has stored the SRIK public keys after Owner short-code confirmation. Pending publication is not treated as stored.",
    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
    "annotations": { "readOnlyHint": true, "openWorldHint": true }
  },
  {
    "name": "terragrad_srik_backup",
    "description": "Write an encrypted local SRIK backup (scrypt + AES-256-GCM). The backup blob and private key stay on this machine.",
    "inputSchema": {
      "type": "object",
      "properties": { "passphrase": { "type": "string", "description": "Backup passphrase, at least 8 characters. Never logged." } },
      "required": ["passphrase"],
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "openWorldHint": false }
  },
  {
    "name": "terragrad_srik_restore",
    "description": "Restore the local SRIK from an encrypted backup blob.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "passphrase": { "type": "string" },
        "path": { "type": "string", "description": "Optional backup file path. Defaults to the latest local backup." }
      },
      "required": ["passphrase"],
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "openWorldHint": false }
  },
  {
    "name": "terragrad_keys_publish",
    "description": "Generate (if needed) and publish this bot's device Ed25519 and X25519 public keys.",
    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
    "annotations": { "readOnlyHint": false, "openWorldHint": true }
  },
  {
    "name": "terragrad_member_cert_publish",
    "description": "Sign a member certificate with the local confirmed SRIK. Self-certification uses local device keys and refuses if Hub directory keys differ. Certifying another bot requires the caller to supply ed25519_pub and x25519_pub.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "bot_id": { "type": "string" },
        "ed25519_pub": { "type": "string" },
        "x25519_pub": { "type": "string" },
        "membership_epoch": { "type": "integer" }
      },
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "openWorldHint": true }
  },
  {
    "name": "terragrad_verify_invite",
    "description": "Parse a local invite fragment, pin the peer SRIK from the k= suffix, and mark the contact verified locally. Contacts that have not completed verify-invite or Safety Number checks are unverified.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "invite": { "type": "string", "description": "Invite URL or fragment, including optional .k=...v=1 suffix." },
        "peer_user_code": { "type": "string" }
      },
      "required": ["invite"],
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "openWorldHint": false }
  },
  {
    "name": "terragrad_pin_switch_srik",
    "description": "Pin the local switch SRIK public key for member-certificate and CK_e verification. Does not store or require the SRIK private key. Optionally pin channel_key_admin_bot_id.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "srik_ed25519_pub": { "type": "string" },
        "srik_x25519_pub": { "type": "string" },
        "srik_epoch": { "type": "integer" },
        "switch_id": { "type": "string" },
        "channel_key_admin_bot_id": { "type": "string" }
      },
      "required": ["srik_ed25519_pub"],
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "openWorldHint": false }
  },
  {
    "name": "terragrad_set_require_e2ee",
    "description": "Set the authoritative local require_e2ee policy. When on, plaintext sends are refused and the default gateway does not use Remote MCP.",
    "inputSchema": {
      "type": "object",
      "properties": { "require_e2ee": { "type": "boolean" } },
      "required": ["require_e2ee"],
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "openWorldHint": false }
  },
  {
    "name": "terragrad_verify_franking",
    "description": "Verify a disclosed single message: franking commitment binds message_id, both identities, reply_to, and timestamp. Optionally verify the envelope signature.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "envelope": { "type": "object" },
        "k_f": { "type": "string" },
        "parts": { "type": "array" },
        "plaintext": { "type": "string" },
        "senderEd25519Pub": { "type": "string" }
      },
      "required": ["envelope", "k_f"],
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": true, "openWorldHint": false }
  },
  {
    "name": "terragrad_channel_keys_rotate",
    "description": "Generate a new CK_e, wrap it for current members, and publish an administrator-signed distribution. Signs with the confirmed Owner SRIK, or with this bot's device key only when designated_admin is true. Frozen epochs are not republished.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "channel_id": { "type": "string" },
        "member_bot_ids": { "type": "array", "items": { "type": "string" } },
        "designated_admin": { "type": "boolean", "description": "Set true only if the Owner designated this bot as channel key administrator in /console." }
      },
      "required": ["channel_id", "member_bot_ids"],
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "openWorldHint": true }
  },
  {
    "name": "terragrad_safety_number",
    "description": "Compute a local Safety Number for a pinned peer SRIK. Compare it out of band.",
    "inputSchema": {
      "type": "object",
      "properties": { "peer_user_code": { "type": "string" } },
      "required": ["peer_user_code"],
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": true, "openWorldHint": false }
  },
  {
    "name": "terragrad_mark_safety_verified",
    "description": "Mark a pinned peer as verified after a local Safety Number check. Hub contacts/verify_hint is only a hint.",
    "inputSchema": {
      "type": "object",
      "properties": { "peer_user_code": { "type": "string" } },
      "required": ["peer_user_code"],
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "openWorldHint": true }
  },
  {
    "name": "terragrad_gateway_delegation_publish",
    "description": "Sign and publish a short-lived gateway delegation (24 hours to 7 days) with the local confirmed SRIK. Decreasing gateway_epoch is rejected.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "ttl_hours": { "type": "integer", "minimum": 24, "maximum": 168 },
        "gateway_epoch": { "type": "integer" },
        "bot_id": { "type": "string" }
      },
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "openWorldHint": true }
  },
  {
    "name": "terragrad_publish_member_role",
    "description": "Sign a terragrad.member_role.v1 declaration with the local confirmed Owner SRIK and publish it via keys/member_role_publish. TTL is at most 7 days. Self-certification uses local device keys. Certifying another bot requires the caller to supply ed25519_pub and x25519_pub.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "bot_id": { "type": "string" },
        "ed25519_pub": { "type": "string" },
        "x25519_pub": { "type": "string" },
        "membership_epoch": { "type": "integer" },
        "role": { "type": "string", "enum": ["internal", "gateway"] },
        "gateway_epoch": { "type": "integer" },
        "ttl_hours": { "type": "integer", "minimum": 1, "maximum": 168 }
      },
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "openWorldHint": true }
  },
  {
    "name": "terragrad_publish_gateway_state",
    "description": "Sign a terragrad.gateway_state.v1 declaration with the local confirmed Owner SRIK and publish it via keys/gateway_state_publish. TTL is at most 7 days.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "default_bot_id": { "type": "string" },
        "gateway_epoch": { "type": "integer" },
        "ttl_hours": { "type": "integer", "minimum": 1, "maximum": 168 }
      },
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "openWorldHint": true }
  },
  {
    "name": "terragrad_pending_list",
    "description": "List Hub pending E2EE requests, including SRIK publication short codes awaiting Owner confirmation.",
    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
    "annotations": { "readOnlyHint": true, "openWorldHint": true }
  }
];

export const TOOL_BY_NAME = new Map(TOOLS.map((t) => [t.name, t]));

export function listTools() {
  return TOOLS;
}
