// Passwords — MAIN-world WebAuthn Passkey Bridge
// Communicates with content.js strictly via window.postMessage authenticated
// with a one-time per-page cryptographic nonce, and falls back transparently
// to native browser/hardware WebAuthn whenever declined or unavailable.

(function () {
  "use strict";

  const scriptEl = document.currentScript;
  const NONCE = scriptEl?.dataset?.icpNonce || "";
  if (scriptEl) {
    delete scriptEl.dataset.icpNonce;
    scriptEl.remove();
  }
  if (!NONCE || !navigator.credentials) {
    return;
  }

  const origGet = navigator.credentials.get?.bind(navigator.credentials);
  const origCreate = navigator.credentials.create?.bind(navigator.credentials);
  if (typeof origGet !== "function" || typeof origCreate !== "function") {
    return;
  }

  const CHANNEL = "icp-passwords-webauthn";
  let reqSeq = 1;
  const inflight = new Map();

  window.addEventListener("message", (event) => {
    if (event.source !== window) return;
    const data = event.data;
    if (
      !data ||
      typeof data !== "object" ||
      data.channel !== CHANNEL ||
      data.direction !== "to-page" ||
      data.nonce !== NONCE
    ) {
      return;
    }
    const pending = inflight.get(data.reqId);
    if (!pending) return;
    inflight.delete(data.reqId);
    clearTimeout(pending.timer);
    pending.resolve(data.payload);
  });

  function callBridge(action, payload, timeoutMs = 90000) {
    return new Promise((resolve) => {
      const reqId = reqSeq++;
      const timer = setTimeout(() => {
        if (inflight.has(reqId)) {
          inflight.delete(reqId);
          resolve({ fallback: true, error: "timeout" });
        }
      }, timeoutMs);
      inflight.set(reqId, { resolve, timer });
      window.postMessage(
        {
          channel: CHANNEL,
          direction: "to-content",
          nonce: NONCE,
          reqId,
          action,
          payload,
        },
        window.location.origin
      );
    });
  }

  function toUint8Array(buf) {
    if (!buf) return new Uint8Array(0);
    if (buf instanceof Uint8Array) return buf;
    if (ArrayBuffer.isView(buf)) {
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    }
    if (buf instanceof ArrayBuffer) {
      return new Uint8Array(buf);
    }
    return new Uint8Array(0);
  }

  function bytesToB64Url(buf) {
    const bytes = toUint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function b64UrlToArrayBuffer(str) {
    if (!str) return new ArrayBuffer(0);
    const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
    const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + pad;
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out.buffer;
  }

  function utf8ToArrayBuffer(str) {
    return new TextEncoder().encode(str).buffer;
  }

  function buildAssertionCredential(clientDataJSONStr, assertion) {
    const rawId = b64UrlToArrayBuffer(assertion.credentialId);
    const clientDataJSON = utf8ToArrayBuffer(clientDataJSONStr);
    const authenticatorData = b64UrlToArrayBuffer(assertion.authenticatorData);
    const signature = b64UrlToArrayBuffer(assertion.signature);
    const userHandle = assertion.userHandle
      ? b64UrlToArrayBuffer(assertion.userHandle)
      : null;

    const response = {
      clientDataJSON,
      authenticatorData,
      signature,
      userHandle,
    };
    if (typeof AuthenticatorAssertionResponse !== "undefined") {
      try {
        Object.setPrototypeOf(response, AuthenticatorAssertionResponse.prototype);
      } catch {
        // Ignore if host browser restricts prototype assignment.
      }
    }

    const cred = {
      id: assertion.credentialId,
      rawId,
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults() {
        return {};
      },
      toJSON() {
        return {
          id: assertion.credentialId,
          rawId: assertion.credentialId,
          type: "public-key",
          authenticatorAttachment: "platform",
          response: {
            clientDataJSON: bytesToB64Url(clientDataJSON),
            authenticatorData: assertion.authenticatorData,
            signature: assertion.signature,
            userHandle: assertion.userHandle || null,
          },
          clientExtensionResults: {},
        };
      },
    };
    return cred;
  }

  function buildAttestationCredential(clientDataJSONStr, reg) {
    const rawId = b64UrlToArrayBuffer(reg.credentialId);
    const clientDataJSON = utf8ToArrayBuffer(clientDataJSONStr);
    const attestationObject = b64UrlToArrayBuffer(reg.attestationObject);
    const authenticatorData = b64UrlToArrayBuffer(reg.authenticatorData);
    const publicKey = b64UrlToArrayBuffer(reg.publicKey);
    const transports = Array.isArray(reg.transports)
      ? reg.transports.slice()
      : ["internal", "hybrid"];
    const alg = typeof reg.publicKeyAlgorithm === "number" ? reg.publicKeyAlgorithm : -7;

    const response = {
      clientDataJSON,
      attestationObject,
      getTransports() {
        return transports.slice();
      },
      getAuthenticatorData() {
        return authenticatorData;
      },
      getPublicKey() {
        return publicKey;
      },
      getPublicKeyAlgorithm() {
        return alg;
      },
    };

    return {
      id: reg.credentialId,
      rawId,
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults() {
        return {};
      },
      toJSON() {
        return {
          id: reg.credentialId,
          rawId: reg.credentialId,
          type: "public-key",
          authenticatorAttachment: "platform",
          response: {
            clientDataJSON: bytesToB64Url(clientDataJSON),
            attestationObject: reg.attestationObject,
            authenticatorData: reg.authenticatorData,
            publicKey: reg.publicKey,
            publicKeyAlgorithm: alg,
            transports,
          },
          clientExtensionResults: {},
        };
      },
    };
  }

  navigator.credentials.get = async function icpCredentialsGet(options) {
    if (!options || !options.publicKey) {
      return origGet(options);
    }
    if (options.signal?.aborted) {
      throw new DOMException("The operation was aborted.", "AbortError");
    }

    const pk = options.publicKey;
    const rpId = (pk.rpId || window.location.hostname || "").toLowerCase();
    const allowCredentials = Array.isArray(pk.allowCredentials)
      ? pk.allowCredentials.map((c) => bytesToB64Url(c.id)).filter(Boolean)
      : [];

    const clientDataJSON = JSON.stringify({
      type: "webauthn.get",
      challenge: bytesToB64Url(pk.challenge),
      origin: window.location.origin,
      crossOrigin: window.top !== window.self,
    });

    try {
      const res = await callBridge("passkey_get", {
        rpId,
        allowCredentials,
        clientDataJSON,
        mediation: options.mediation || "optional",
      });

      if (res && res.ok && res.assertion) {
        return buildAssertionCredential(clientDataJSON, res.assertion);
      }
      if (res && res.cancelled) {
        throw new DOMException("Passkey request was cancelled by the user.", "NotAllowedError");
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "NotAllowedError") {
        throw err;
      }
      // Fall through to native WebAuthn on any unexpected bridge error.
    }

    return origGet(options);
  };

  navigator.credentials.create = async function icpCredentialsCreate(options) {
    if (!options || !options.publicKey) {
      return origCreate(options);
    }
    if (options.signal?.aborted) {
      throw new DOMException("The operation was aborted.", "AbortError");
    }

    const pk = options.publicKey;
    // Check that ES256 (-7) is accepted by the relying party before offering iCloud Passkey.
    const pubKeyCredParams = Array.isArray(pk.pubKeyCredParams) ? pk.pubKeyCredParams : [];
    const acceptsEs256 =
      pubKeyCredParams.length === 0 ||
      pubKeyCredParams.some((p) => p && p.alg === -7);
    if (!acceptsEs256) {
      return origCreate(options);
    }

    const rpId = (pk.rp?.id || window.location.hostname || "").toLowerCase();
    const userHandle = bytesToB64Url(pk.user?.id);
    const userName = String(pk.user?.name || "");
    const displayName = String(pk.user?.displayName || userName);

    const clientDataJSON = JSON.stringify({
      type: "webauthn.create",
      challenge: bytesToB64Url(pk.challenge),
      origin: window.location.origin,
      crossOrigin: window.top !== window.self,
    });

    try {
      const res = await callBridge("passkey_create", {
        rpId,
        rpName: String(pk.rp?.name || rpId),
        userHandle,
        userName,
        displayName,
        clientDataJSON,
      });

      if (res && res.ok && res.registration) {
        return buildAttestationCredential(clientDataJSON, res.registration);
      }
      if (res && res.cancelled) {
        throw new DOMException("Passkey creation was cancelled by the user.", "NotAllowedError");
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "NotAllowedError") {
        throw err;
      }
    }

    return origCreate(options);
  };
})();
