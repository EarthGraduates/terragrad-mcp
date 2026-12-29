export const E2EE_RPC = {
  E2EE_REQUIRED: -32030,
  E2EE_REQUIRES_LOCAL_MCP: -32031,
  CHANNEL_E2EE_REQUIRES_LOCAL_MCP: -32032,
  E2EE_SIGNATURE_INVALID: -32033,
  E2EE_DOWNGRADE_DETECTED: -32034,
  PEER_KEY_MISMATCH: -32035,
  KEY_ROTATION_REQUIRED: -32036,
  UNDELIVERABLE_KEY_ROTATED: -32037,
  GATEWAY_DELEGATION_INVALID: -32038,
  GATEWAY_INTERNAL_FORBIDDEN: -32039,
  MEMBER_ROLE_INVALID: -32040,
  GATEWAY_STATE_INVALID: -32041,
};

export class E2eeError extends Error {
  constructor(name, message, extra) {
    super(message);
    this.name = "E2eeError";
    this.codeName = name;
    this.rpc = E2EE_RPC[name] ?? -32033;
    this.data = { code: name, ...(extra || {}) };
  }
}

export function e2eeErrorResult(err) {
  const code = err.codeName || "E2EE_SIGNATURE_INVALID";
  const rpc = err.rpc ?? E2EE_RPC[code] ?? -32033;
  const body = {
    ok: false,
    error: {
      code,
      rpc_code: rpc,
      message: err.message,
      ...(err.data || {}),
    },
  };
  return {
    content: [{ type: "text", text: JSON.stringify(body, null, 2) }],
    structuredContent: body,
    isError: true,
  };
}
