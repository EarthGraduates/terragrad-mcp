// Runner-side verify-then-decrypt. Does not use model-facing decryptMessage semantics.
import { createKeystore } from "../keystore.js";
import { openDirectMessage } from "../envelope.js";
import { verifyMemberCertificate } from "../delegation.js";
import { E2eeError } from "../errors.js";

export function localSwitchSrikPub(store) {
  const srik = store.loadSrik();
  if (srik && srik.srik_ed25519_pub) return srik.srik_ed25519_pub;
  return store.loadPolicy().switch_srik_pub?.srik_ed25519_pub || null;
}

export function decryptInternalDm({ store, envelope, senderDir, srikPub }) {
  const cert = verifyMemberCertificate(senderDir.device_key, srikPub);
  const device = store.loadDevice();
  if (!device) throw new E2eeError("E2EE_SIGNATURE_INVALID", "local device key missing");
  return openDirectMessage({
    envelope,
    recipientX25519Priv: device.x25519_priv,
    senderEd25519Pub: cert.ed25519_pub,
  });
}

export function loadProfileStore(home) {
  return createKeystore({ TERRAGRAD_HOME: home });
}
