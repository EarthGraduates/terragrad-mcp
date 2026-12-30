export { resolveApiKey, readApiKeyFile, ApiKeyError } from "./api-key.js";

export const E2EE_V = 1;
export const SECURITY_PLAINTEXT = "plaintext_tls";
export const SECURITY_E2EE_V1 = "e2ee_v1";
export const SUITE_E2EE_V1 = "TG-E2EE-v1-HPKE-X25519-AES256GCM";
export const FRANK_LABEL = "TG-FRANK-v1";
export const HPKE_INFO = "TG-E2EE-v1";
export const PLACEHOLDER_TEXT = "[encrypted e2ee_v1 message; plaintext unavailable]";
export const GDC_MIN_TTL_MS = 24 * 3600 * 1000;
export const GDC_MAX_TTL_MS = 7 * 24 * 3600 * 1000;
export const ROLE_MAX_TTL_MS = 7 * 24 * 3600 * 1000;
export const CLOCK_SKEW_MS = 60 * 1000;
export const MEMBER_ROLE_TYPE = "terragrad.member_role.v1";
export const GATEWAY_STATE_TYPE = "terragrad.gateway_state.v1";

export const SIGNED_ENVELOPE_FIELDS = [
  "v", "security_mode", "suite",
  "from_switch_id", "from_user_code", "from_bot_id",
  "to_switch_id", "to_user_code", "to_bot_id", "channel_id",
  "sender_gateway_epoch", "key_epoch",
  "message_id", "client_message_id", "reply_to_message_id",
  "created_at_sender", "sender_seq", "prev_sender_hash",
  "ciphertext", "nonce", "enc", "wrapped_mk",
  "signer_kid", "commitment", "payload_sha256",
];

export const AAD_OMIT_FIELDS = [
  "ciphertext", "nonce", "enc", "wrapped_mk", "payload_sha256", "commitment",
];

export function gdcCanonical(rec) {
  return {
    bot_gw_ed25519_pub: rec.bot_gw_ed25519_pub,
    bot_gw_x25519_pub: rec.bot_gw_x25519_pub,
    bot_id: rec.bot_id,
    gateway_epoch: Number(rec.gateway_epoch),
    not_after: rec.not_after,
    not_before: rec.not_before,
    srik_epoch: Number(rec.srik_epoch),
    switch_id: rec.switch_id,
  };
}

export function memberCertCanonical(rec) {
  return {
    bot_id: rec.bot_id,
    ed25519_pub: rec.ed25519_pub,
    membership_epoch: Number(rec.membership_epoch),
    switch_id: rec.switch_id,
    x25519_pub: rec.x25519_pub,
  };
}

export function channelDistCanonical(rec) {
  return {
    admin_kid: rec.admin_kid,
    channel_id: rec.channel_id,
    envelopes: rec.envelopes,
    epoch: Number(rec.epoch),
    switch_id: rec.switch_id,
  };
}

export function srikRotationCanonical(rec) {
  return {
    backup_commitment: rec.backup_commitment || "",
    prev_srik_ed25519_pub: rec.prev_srik_ed25519_pub || "",
    srik_ed25519_pub: rec.srik_ed25519_pub,
    srik_epoch: Number(rec.srik_epoch),
    srik_x25519_pub: rec.srik_x25519_pub,
    switch_id: rec.switch_id,
  };
}

export function memberRoleCanonical(rec) {
  return {
    bot_id: rec.bot_id,
    ed25519_pub: rec.ed25519_pub,
    gateway_epoch: Number(rec.gateway_epoch),
    issued_at: rec.issued_at,
    membership_epoch: Number(rec.membership_epoch),
    not_after: rec.not_after,
    role: rec.role,
    switch_id: rec.switch_id,
    type: rec.type || MEMBER_ROLE_TYPE,
    x25519_pub: rec.x25519_pub,
  };
}

export function gatewayStateCanonical(rec) {
  return {
    default_bot_id: rec.default_bot_id,
    gateway_epoch: Number(rec.gateway_epoch),
    issued_at: rec.issued_at,
    not_after: rec.not_after,
    switch_id: rec.switch_id,
    type: rec.type || GATEWAY_STATE_TYPE,
  };
}
