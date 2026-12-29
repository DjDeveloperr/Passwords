// Passwords — Cross-Browser Content Script
// 1. Injects MAIN-world WebAuthn passkey bridge with strict per-page nonce.
// 2. Detects login, signup, and 2FA/OTP inputs and renders a Shadow DOM
//    isolated Apple-style inline autofill badge & account popover.
// 3. Detects form/SPA submissions to offer unobtrusive Save/Update banners.
// 4. Handles explicit user confirmation dialogs for WebAuthn passkeys.

(function () {
  "use strict";

  const api = typeof globalThis.browser !== "undefined" ? globalThis.browser : globalThis.chrome;
  if (!api || !api.runtime) return;

  const isTopFrame = window.top === window.self;
  const isWebOrigin = window.location.protocol === "https:" || window.location.protocol === "http:";
  if (!isWebOrigin) return;

  // ── 1. MAIN-World WebAuthn Bridge Injection (document_start) ──────────────

  const WEBAUTHN_CHANNEL = "icp-passwords-webauthn";
  let webauthnNonce = "";

  function generateNonce() {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function injectWebAuthnBridge() {
    const canWebAuthn =
      window.location.protocol === "https:" ||
      window.location.hostname === "localhost" ||
      window.location.hostname.endsWith(".localhost");
    if (!canWebAuthn || !isTopFrame) return;

    webauthnNonce = generateNonce();
    try {
      const script = document.createElement("script");
      script.src = api.runtime.getURL("src/page-webauthn.js");
      script.dataset.icpNonce = webauthnNonce;
      (document.head || document.documentElement).appendChild(script);
    } catch {
      webauthnNonce = "";
    }
  }

  injectWebAuthnBridge();

  function sendBg(msg) {
    return new Promise((resolve) => {
      try {
        api.runtime.sendMessage(msg, (resp) => {
          if (api.runtime.lastError) {
            resolve({ ok: false, error: api.runtime.lastError.message });
            return;
          }
          resolve(resp || { ok: false });
        });
      } catch (err) {
        resolve({ ok: false, error: err?.message || "extension disconnected" });
      }
    });
  }

  // Listen for authenticated WebAuthn requests from page-webauthn.js
  if (webauthnNonce) {
    window.addEventListener("message", async (event) => {
      if (event.source !== window) return;
      const data = event.data;
      if (
        !data ||
        typeof data !== "object" ||
        data.channel !== WEBAUTHN_CHANNEL ||
        data.direction !== "to-content" ||
        data.nonce !== webauthnNonce
      ) {
        return;
      }

      const reply = (payload) => {
        window.postMessage(
          {
            channel: WEBAUTHN_CHANNEL,
            direction: "to-page",
            nonce: webauthnNonce,
            reqId: data.reqId,
            payload,
          },
          window.location.origin
        );
      };

      const settingsResp = await sendBg({ type: "get_settings" });
      if (!settingsResp?.settings?.passkeyBridgeEnabled) {
        reply({ fallback: true });
        return;
      }

      if (data.action === "passkey_get") {
        const { rpId, allowCredentials, clientDataJSON } = data.payload || {};
        const listResp = await sendBg({
          type: "passkey_list",
          rpId,
          allowCredentials,
        });
        if (!listResp?.ok || !Array.isArray(listResp.passkeys) || listResp.passkeys.length === 0) {
          reply({ fallback: true });
          return;
        }

        const choice = await showPasskeyGetModal(rpId, listResp.passkeys);
        if (choice.action === "fallback") {
          reply({ fallback: true });
          return;
        }
        if (choice.action === "cancel") {
          reply({ cancelled: true });
          return;
        }

        const signResp = await sendBg({
          type: "passkey_get",
          rpId: choice.passkey.rpId || rpId,
          credentialId: choice.passkey.credentialId,
          clientDataJSON,
        });
        if (signResp?.ok && signResp.assertion) {
          reply({ ok: true, assertion: signResp.assertion });
        } else {
          reply({ fallback: true, error: signResp?.error });
        }
        return;
      }

      if (data.action === "passkey_create") {
        const { rpId, rpName, userHandle, userName, displayName, clientDataJSON } =
          data.payload || {};
        const statusResp = await sendBg({ type: "status" });
        if (
          !statusResp?.ok ||
          !statusResp.daemon_running ||
          statusResp.locked ||
          !statusResp.logged_in ||
          !statusResp.joined
        ) {
          reply({ fallback: true });
          return;
        }

        const choice = await showPasskeyCreateModal(rpId, rpName, userName, displayName);
        if (choice.action === "fallback") {
          reply({ fallback: true });
          return;
        }
        if (choice.action === "cancel") {
          reply({ cancelled: true });
          return;
        }

        const createResp = await sendBg({
          type: "passkey_create",
          rpId,
          userHandle,
          userName,
          displayName,
          clientDataJSON,
        });
        if (createResp?.ok && createResp.registration) {
          reply({ ok: true, registration: createResp.registration });
        } else {
          reply({ fallback: true, error: createResp?.error });
        }
      }
    });
  }

  // ── 2. Isolated Shadow DOM Host & Styles ──────────────────────────────────

  let uiHost = null;
  let shadow = null;
  let badgeEl = null;
  let popoverEl = null;
  let bannerEl = null;
  let modalEl = null;

  const SHADOW_CSS = `
    :host {
      all: initial;
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", system-ui, sans-serif;
      color-scheme: light dark;
    }
    *, *::before, *::after {
      box-sizing: border-box;
      font-family: inherit;
    }
    :host {
      --bg: rgba(255, 255, 255, 0.96);
      --bg-elev: #ffffff;
      --bg-alt: #f2f2f7;
      --bg-hover: rgba(0, 122, 255, 0.10);
      --text: #1c1c1e;
      --text2: #636366;
      --text3: #8e8e93;
      --border: rgba(60, 60, 67, 0.16);
      --accent: #007aff;
      --accent-hover: #0066d6;
      --green: #34c759;
      --red: #ff3b30;
      --shadow: 0 12px 32px rgba(0, 0, 0, 0.16), 0 2px 6px rgba(0, 0, 0, 0.08);
    }
    @media (prefers-color-scheme: dark) {
      :host {
        --bg: rgba(34, 34, 38, 0.96);
        --bg-elev: #2c2c2e;
        --bg-alt: #1c1c1e;
        --bg-hover: rgba(10, 132, 255, 0.18);
        --text: #f5f5f7;
        --text2: #aeaeb2;
        --text3: #8e8e93;
        --border: rgba(255, 255, 255, 0.14);
        --accent: #0a84ff;
        --accent-hover: #409cff;
        --green: #30d158;
        --red: #ff453a;
        --shadow: 0 16px 40px rgba(0, 0, 0, 0.55), 0 2px 8px rgba(0, 0, 0, 0.35);
      }
    }

    .icp-badge {
      position: fixed;
      z-index: 2147483645;
      width: 24px;
      height: 24px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--accent);
      display: flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      padding: 0;
      box-shadow: 0 1px 4px rgba(0, 0, 0, 0.12);
      transition: transform 0.12s ease, background 0.12s ease;
    }
    .icp-badge:hover {
      background: var(--bg-hover);
      transform: scale(1.06);
    }
    .icp-badge svg {
      width: 14px;
      height: 14px;
      display: block;
    }

    .icp-popover {
      position: fixed;
      z-index: 2147483646;
      min-width: 272px;
      max-width: 340px;
      max-height: 300px;
      overflow-y: auto;
      background: var(--bg);
      backdrop-filter: blur(20px) saturate(180%);
      -webkit-backdrop-filter: blur(20px) saturate(180%);
      border: 1px solid var(--border);
      border-radius: 12px;
      box-shadow: var(--shadow);
      padding: 6px;
      color: var(--text);
      font-size: 13px;
      line-height: 1.35;
    }
    .icp-pop-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 4px 8px 6px;
      font-size: 11px;
      font-weight: 600;
      color: var(--text3);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    .icp-pop-item {
      width: 100%;
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 8px 9px;
      border: none;
      border-radius: 8px;
      background: transparent;
      color: var(--text);
      text-align: left;
      cursor: pointer;
      transition: background 0.1s ease;
    }
    .icp-pop-item:hover {
      background: var(--bg-hover);
    }
    .icp-pop-icon {
      width: 28px;
      height: 28px;
      border-radius: 7px;
      background: var(--bg-alt);
      color: var(--accent);
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .icp-pop-meta {
      flex: 1;
      min-width: 0;
    }
    .icp-pop-title {
      font-size: 13px;
      font-weight: 600;
      color: var(--text);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .icp-pop-sub {
      font-size: 11.5px;
      color: var(--text2);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .icp-totp-pill {
      font-family: ui-monospace, "SF Mono", Menlo, monospace;
      font-size: 11px;
      font-weight: 600;
      padding: 2px 6px;
      border-radius: 5px;
      background: rgba(0, 122, 255, 0.14);
      color: var(--accent);
      flex-shrink: 0;
    }
    .icp-pop-divider {
      height: 1px;
      background: var(--border);
      margin: 4px 6px;
    }

    .icp-banner {
      position: fixed;
      top: 16px;
      right: 16px;
      z-index: 2147483647;
      width: 332px;
      background: var(--bg);
      backdrop-filter: blur(22px) saturate(180%);
      -webkit-backdrop-filter: blur(22px) saturate(180%);
      border: 1px solid var(--border);
      border-radius: 14px;
      box-shadow: var(--shadow);
      padding: 14px 16px;
      color: var(--text);
      font-size: 13px;
      animation: icpSlideIn 0.18s ease-out;
    }
    @keyframes icpSlideIn {
      from { opacity: 0; transform: translateY(-10px) scale(0.98); }
      to { opacity: 1; transform: translateY(0) scale(1); }
    }
    .icp-banner-head {
      display: flex;
      align-items: center;
      gap: 10px;
      margin-bottom: 10px;
    }
    .icp-banner-title {
      font-size: 14px;
      font-weight: 600;
      color: var(--text);
      flex: 1;
    }
    .icp-close-x {
      border: none;
      background: transparent;
      color: var(--text3);
      font-size: 16px;
      line-height: 1;
      cursor: pointer;
      padding: 4px;
      border-radius: 6px;
    }
    .icp-close-x:hover {
      background: var(--bg-alt);
      color: var(--text);
    }
    .icp-field {
      margin-bottom: 8px;
    }
    .icp-field label {
      display: block;
      font-size: 11px;
      font-weight: 500;
      color: var(--text2);
      margin-bottom: 3px;
    }
    .icp-input-row {
      display: flex;
      align-items: center;
      gap: 6px;
    }
    .icp-input {
      width: 100%;
      padding: 7px 10px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg-alt);
      color: var(--text);
      font-size: 12.5px;
      outline: none;
    }
    .icp-input:focus {
      border-color: var(--accent);
    }
    .icp-actions {
      display: flex;
      justify-content: flex-end;
      gap: 8px;
      margin-top: 12px;
    }
    .icp-btn {
      border: none;
      border-radius: 8px;
      padding: 7px 13px;
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.12s ease, opacity 0.12s ease;
    }
    .icp-btn:disabled {
      opacity: 0.6;
      cursor: default;
    }
    .icp-btn-secondary {
      background: var(--bg-alt);
      color: var(--text);
      border: 1px solid var(--border);
    }
    .icp-btn-secondary:hover:not(:disabled) {
      filter: brightness(0.96);
    }
    .icp-btn-primary {
      background: var(--accent);
      color: #ffffff;
    }
    .icp-btn-primary:hover:not(:disabled) {
      background: var(--accent-hover);
    }
    .icp-banner-err {
      margin-top: 8px;
      padding: 7px 9px;
      border-radius: 8px;
      background: rgba(255, 59, 48, 0.14);
      color: var(--red);
      font-size: 12px;
    }

    .icp-modal-backdrop {
      position: fixed;
      inset: 0;
      z-index: 2147483647;
      background: rgba(0, 0, 0, 0.36);
      backdrop-filter: blur(4px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
    }
    .icp-modal {
      width: 368px;
      max-width: 100%;
      background: var(--bg);
      backdrop-filter: blur(24px) saturate(180%);
      border: 1px solid var(--border);
      border-radius: 16px;
      box-shadow: var(--shadow);
      padding: 18px;
      color: var(--text);
    }
    .icp-modal-sub {
      font-size: 12.5px;
      color: var(--text2);
      margin: 4px 0 12px;
    }
    .icp-pk-list {
      display: flex;
      flex-direction: column;
      gap: 6px;
      margin-bottom: 14px;
      max-height: 180px;
      overflow-y: auto;
    }
    .icp-pk-option {
      display: flex;
      align-items: center;
      gap: 10px;
      width: 100%;
      padding: 9px 11px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--bg-alt);
      color: var(--text);
      cursor: pointer;
      text-align: left;
    }
    .icp-pk-option.selected {
      border-color: var(--accent);
      background: var(--bg-hover);
    }
  `;

  const KEY_SVG = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"/><path d="M10.85 12.15 19 4"/><path d="m18 5 2 2"/><path d="m15 8 2 2"/></svg>`;
  const PASSKEY_SVG = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="7" r="3.5"/><path d="M2.5 19.5c0-3.2 2.9-5.5 6.5-5.5 1.3 0 2.5.3 3.5.9"/><circle cx="17.5" cy="15.5" r="2.5"/><path d="M17.5 18v3.5M17.5 20h2"/></svg>`;
  const SPARKLE_SVG = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l1.7 5.3L19 10l-5.3 1.7L12 17l-1.7-5.3L5 10l5.3-1.7L12 3z"/></svg>`;
  const LOCK_SVG = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>`;

  function ensureShadow() {
    if (shadow) return shadow;
    const root = document.documentElement || document.body;
    if (!root) return null;
    uiHost = document.createElement("div");
    uiHost.setAttribute("data-icp-passwords-ui", "1");
    shadow = uiHost.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = SHADOW_CSS;
    shadow.appendChild(style);
    root.appendChild(uiHost);
    return shadow;
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatTotp(code) {
    const clean = String(code || "").replace(/\s+/g, "");
    if (clean.length === 6) return `${clean.slice(0, 3)} ${clean.slice(3)}`;
    if (clean.length === 8) return `${clean.slice(0, 4)} ${clean.slice(4)}`;
    return clean;
  }

  // ── 3. WebAuthn Confirmation Modals ───────────────────────────────────────

  function showPasskeyGetModal(rpId, passkeys) {
    return new Promise((resolve) => {
      const sh = ensureShadow();
      if (!sh) {
        resolve({ action: "fallback" });
        return;
      }
      if (modalEl) modalEl.remove();

      let selectedIdx = 0;
      const backdrop = document.createElement("div");
      backdrop.className = "icp-modal-backdrop";
      backdrop.innerHTML = `
        <div class="icp-modal" role="dialog" aria-modal="true">
          <div class="icp-banner-head" style="margin-bottom:4px">
            <div class="icp-pop-icon">${PASSKEY_SVG}</div>
            <div class="icp-banner-title">Sign In with Passkey</div>
            <button class="icp-close-x" data-act="cancel" aria-label="Cancel">×</button>
          </div>
          <div class="icp-modal-sub">Choose an iCloud Keychain passkey for <strong>${escapeHtml(rpId)}</strong>:</div>
          <div class="icp-pk-list"></div>
          <div class="icp-actions" style="justify-content:space-between">
            <button class="icp-btn icp-btn-secondary" data-act="fallback">Use Security Key</button>
            <div style="display:flex;gap:8px">
              <button class="icp-btn icp-btn-secondary" data-act="cancel">Cancel</button>
              <button class="icp-btn icp-btn-primary" data-act="confirm">Continue</button>
            </div>
          </div>
        </div>
      `;

      const listEl = backdrop.querySelector(".icp-pk-list");
      const renderList = () => {
        listEl.innerHTML = "";
        passkeys.forEach((pk, idx) => {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "icp-pk-option" + (idx === selectedIdx ? " selected" : "");
          const label = pk.userName || pk.displayName || "Passkey";
          const sub = pk.displayName && pk.displayName !== label ? `${pk.displayName} · ${pk.rpId}` : pk.rpId;
          btn.innerHTML = `
            <div class="icp-pop-icon">${PASSKEY_SVG}</div>
            <div class="icp-pop-meta">
              <div class="icp-pop-title">${escapeHtml(label)}</div>
              <div class="icp-pop-sub">${escapeHtml(sub)}</div>
            </div>
          `;
          btn.addEventListener("click", () => {
            selectedIdx = idx;
            renderList();
          });
          listEl.appendChild(btn);
        });
      };
      renderList();

      const finish = (result) => {
        backdrop.remove();
        if (modalEl === backdrop) modalEl = null;
        resolve(result);
      };

      backdrop.querySelectorAll("[data-act='cancel']").forEach((el) =>
        el.addEventListener("click", () => finish({ action: "cancel" }))
      );
      backdrop.querySelector("[data-act='fallback']").addEventListener("click", () =>
        finish({ action: "fallback" })
      );
      backdrop.querySelector("[data-act='confirm']").addEventListener("click", () =>
        finish({ action: "confirm", passkey: passkeys[selectedIdx] })
      );

      modalEl = backdrop;
      sh.appendChild(backdrop);
    });
  }

  function showPasskeyCreateModal(rpId, rpName, userName, displayName) {
    return new Promise((resolve) => {
      const sh = ensureShadow();
      if (!sh) {
        resolve({ action: "fallback" });
        return;
      }
      if (modalEl) modalEl.remove();

      const backdrop = document.createElement("div");
      backdrop.className = "icp-modal-backdrop";
      backdrop.innerHTML = `
        <div class="icp-modal" role="dialog" aria-modal="true">
          <div class="icp-banner-head" style="margin-bottom:4px">
            <div class="icp-pop-icon">${PASSKEY_SVG}</div>
            <div class="icp-banner-title">Save Passkey to Passwords?</div>
            <button class="icp-close-x" data-act="cancel" aria-label="Cancel">×</button>
          </div>
          <div class="icp-modal-sub">
            Create a synced iCloud Keychain passkey for <strong>${escapeHtml(rpName || rpId)}</strong>
            (${escapeHtml(userName || displayName || "account")}).
          </div>
          <div class="icp-actions" style="justify-content:space-between">
            <button class="icp-btn icp-btn-secondary" data-act="fallback">Use Security Key</button>
            <div style="display:flex;gap:8px">
              <button class="icp-btn icp-btn-secondary" data-act="cancel">Cancel</button>
              <button class="icp-btn icp-btn-primary" data-act="confirm">Save Passkey</button>
            </div>
          </div>
        </div>
      `;

      const finish = (result) => {
        backdrop.remove();
        if (modalEl === backdrop) modalEl = null;
        resolve(result);
      };

      backdrop.querySelectorAll("[data-act='cancel']").forEach((el) =>
        el.addEventListener("click", () => finish({ action: "cancel" }))
      );
      backdrop.querySelector("[data-act='fallback']").addEventListener("click", () =>
        finish({ action: "fallback" })
      );
      backdrop.querySelector("[data-act='confirm']").addEventListener("click", () =>
        finish({ action: "confirm" })
      );

      modalEl = backdrop;
      sh.appendChild(backdrop);
    });
  }

  // ── 4. Smart Input Detection & Framework-Safe Filling ─────────────────────

  const OTP_HINT_RE = /\b(otp|totp|2fa|mfa|one[-_ ]?time|verification[-_ ]?code|auth[-_ ]?code|security[-_ ]?code|token)\b/i;
  const USER_HINT_RE = /\b(user|username|email|e-mail|login|account|identifier|handle|userid|appleid)\b/i;
  const SEARCH_HINT_RE = /\b(search|query|filter|find)\b/i;

  function isVisibleInput(el) {
    if (!(el instanceof HTMLInputElement)) return false;
    if (el.disabled || el.readOnly) return false;
    const t = (el.type || "text").toLowerCase();
    if (["hidden", "submit", "button", "checkbox", "radio", "file", "image", "range", "color", "date"].includes(t)) {
      return false;
    }
    const style = window.getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity) === 0) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width >= 32 && rect.height >= 16;
  }

  function inputDescriptor(el) {
    return [
      el.name || "",
      el.id || "",
      el.placeholder || "",
      el.getAttribute("aria-label") || "",
      el.autocomplete || "",
    ].join(" ");
  }

  function classifyInput(el) {
    if (!isVisibleInput(el)) return null;
    const type = (el.type || "text").toLowerCase();
    const ac = (el.autocomplete || "").toLowerCase();
    const desc = inputDescriptor(el);

    if (type === "password") {
      if (ac.includes("new-password")) return "new-password";
      return "password";
    }
    if (ac === "one-time-code") return "otp";
    if ((type === "text" || type === "tel" || type === "number") && OTP_HINT_RE.test(desc)) {
      return "otp";
    }
    if (type === "search" || SEARCH_HINT_RE.test(desc)) return null;
    if (ac === "username" || ac === "email" || type === "email") return "username";

    if (type === "text" || type === "tel") {
      const form = el.form || el.closest("form");
      if (form && form.querySelector("input[type='password']")) {
        return "username";
      }
      if (USER_HINT_RE.test(desc)) {
        return "username";
      }
    }
    return null;
  }

  function setNativeValue(input, value) {
    if (!input) return;
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
    if (setter) {
      setter.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    input.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  }

  function findFormInputs(anchorInput) {
    const scope = anchorInput?.form || anchorInput?.closest("form") || document;
    const allInputs = Array.from(scope.querySelectorAll("input")).filter(isVisibleInput);

    let usernameEl = null;
    let passwordEls = [];
    let otpEl = null;

    for (const inp of allInputs) {
      const kind = classifyInput(inp);
      if (kind === "password" || kind === "new-password") {
        passwordEls.push(inp);
      } else if (kind === "otp" && !otpEl) {
        otpEl = inp;
      } else if (kind === "username" && !usernameEl) {
        usernameEl = inp;
      }
    }

    // If anchor itself is one of these roles, prefer it directly.
    if (anchorInput) {
      const ak = classifyInput(anchorInput);
      if (ak === "username") usernameEl = anchorInput;
      if (ak === "otp") otpEl = anchorInput;
      if ((ak === "password" || ak === "new-password") && !passwordEls.includes(anchorInput)) {
        passwordEls.unshift(anchorInput);
      }
    }

    // Heuristic: if password exists without explicit username, pick the text/email input right before it.
    if (!usernameEl && passwordEls.length > 0) {
      const pwIdx = allInputs.indexOf(passwordEls[0]);
      for (let i = pwIdx - 1; i >= 0; i--) {
        const cand = allInputs[i];
        const t = (cand.type || "text").toLowerCase();
        if (t === "text" || t === "email" || t === "tel") {
          usernameEl = cand;
          break;
        }
      }
    }

    return { usernameEl, passwordEls, otpEl };
  }

  function fillCredentialIntoPage({ username, password, totp, onlyTotp, onlyPassword }, anchorInput) {
    const { usernameEl, passwordEls, otpEl } = findFormInputs(anchorInput);
    let filledAny = false;

    if (onlyTotp) {
      const target = otpEl || (anchorInput && isVisibleInput(anchorInput) ? anchorInput : null);
      if (target && totp) {
        setNativeValue(target, String(totp).replace(/\s+/g, ""));
        filledAny = true;
      }
      return filledAny;
    }

    if (onlyPassword) {
      if (passwordEls.length > 0 && password) {
        for (const pw of passwordEls) {
          setNativeValue(pw, password);
        }
        filledAny = true;
      } else if (anchorInput && isVisibleInput(anchorInput) && password) {
        setNativeValue(anchorInput, password);
        filledAny = true;
      }
      return filledAny;
    }

    if (usernameEl && username) {
      setNativeValue(usernameEl, username);
      filledAny = true;
    }
    if (passwordEls.length > 0 && password) {
      setNativeValue(passwordEls[0], password);
      filledAny = true;
    }
    if (otpEl && totp) {
      setNativeValue(otpEl, String(totp).replace(/\s+/g, ""));
      filledAny = true;
    }
    return filledAny;
  }

  // ── 5. Inline Autofill Badge & Popover ────────────────────────────────────

  let activeInput = null;
  let activeKind = null;
  let cachedOriginResp = null;
  let cacheTimestamp = 0;

  async function fetchOriginData(force = false) {
    if (!force && cachedOriginResp && Date.now() - cacheTimestamp < 4000) {
      return cachedOriginResp;
    }
    const resp = await sendBg({ type: "list_for_origin" });
    cachedOriginResp = resp;
    cacheTimestamp = Date.now();
    return resp;
  }

  function hidePopover() {
    if (popoverEl) {
      popoverEl.remove();
      popoverEl = null;
    }
  }

  function hideBadge() {
    if (badgeEl) {
      badgeEl.remove();
      badgeEl = null;
    }
  }

  function positionBadgeFor(input) {
    if (!badgeEl || !input) return;
    const rect = input.getBoundingClientRect();
    if (rect.width < 32 || rect.height < 16 || rect.bottom < 0 || rect.top > window.innerHeight) {
      badgeEl.style.display = "none";
      return;
    }
    badgeEl.style.display = "flex";
    const size = 24;
    const top = Math.round(rect.top + (rect.height - size) / 2);
    const left = Math.round(rect.right - size - 7);
    badgeEl.style.top = `${top}px`;
    badgeEl.style.left = `${left}px`;
  }

  function positionPopoverFor(input) {
    if (!popoverEl || !input) return;
    const rect = input.getBoundingClientRect();
    const popRect = popoverEl.getBoundingClientRect();
    let top = rect.bottom + 6;
    if (top + popRect.height > window.innerHeight - 10) {
      top = Math.max(8, rect.top - popRect.height - 6);
    }
    let left = rect.left;
    if (left + popRect.width > window.innerWidth - 10) {
      left = Math.max(8, window.innerWidth - popRect.width - 10);
    }
    popoverEl.style.top = `${Math.round(top)}px`;
    popoverEl.style.left = `${Math.round(left)}px`;
  }

  function showBadgeFor(input) {
    const sh = ensureShadow();
    if (!sh) return;
    if (!badgeEl) {
      badgeEl = document.createElement("button");
      badgeEl.type = "button";
      badgeEl.className = "icp-badge";
      badgeEl.title = "Autofill with Passwords";
      badgeEl.innerHTML = KEY_SVG;
      badgeEl.addEventListener("mousedown", (e) => {
        e.preventDefault(); // Keep focus on the input
      });
      badgeEl.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        if (popoverEl) {
          hidePopover();
        } else if (activeInput) {
          openPopoverFor(activeInput, activeKind, true);
        }
      });
      sh.appendChild(badgeEl);
    }
    positionBadgeFor(input);
  }

  async function openPopoverFor(input, kind, forceRefresh = false) {
    const sh = ensureShadow();
    if (!sh || !input) return;

    const data = await fetchOriginData(forceRefresh);
    if (activeInput !== input) return;

    hidePopover();
    popoverEl = document.createElement("div");
    popoverEl.className = "icp-popover";
    popoverEl.addEventListener("mousedown", (e) => e.preventDefault());

    const head = document.createElement("div");
    head.className = "icp-pop-head";
    head.innerHTML = `<span>Passwords</span><span>${escapeHtml(window.location.hostname)}</span>`;
    popoverEl.appendChild(head);

    if (data?.locked || data?.auth_required) {
      const unlockBtn = document.createElement("button");
      unlockBtn.type = "button";
      unlockBtn.className = "icp-pop-item";
      unlockBtn.innerHTML = `
        <div class="icp-pop-icon">${LOCK_SVG}</div>
        <div class="icp-pop-meta">
          <div class="icp-pop-title">Unlock Passwords</div>
          <div class="icp-pop-sub">Authenticate with Touch ID, Security Key, or Password</div>
        </div>
      `;
      unlockBtn.addEventListener("click", async () => {
        unlockBtn.querySelector(".icp-pop-title").textContent = "Unlocking…";
        const res = await sendBg({ type: "unlock", method: "auto" });
        if (res?.ok) {
          await openPopoverFor(input, kind, true);
        } else {
          unlockBtn.querySelector(".icp-pop-title").textContent = "Unlock Passwords";
          unlockBtn.querySelector(".icp-pop-sub").textContent = res?.error || "Unlock cancelled";
        }
      });
      popoverEl.appendChild(unlockBtn);
    } else if (!data?.ok) {
      const info = document.createElement("div");
      info.style.cssText = "padding:8px 10px;color:var(--text2);font-size:12px;";
      info.textContent = data?.error || "Passwords daemon is not connected.";
      popoverEl.appendChild(info);
    } else {
      const creds = Array.isArray(data.credentials) ? data.credentials : [];
      const matching = kind === "otp" ? creds.filter((c) => c.has_totp && c.verification_code) : creds;

      if (matching.length === 0 && kind !== "new-password") {
        const empty = document.createElement("div");
        empty.style.cssText = "padding:8px 10px;color:var(--text2);font-size:12px;";
        empty.textContent =
          kind === "otp"
            ? "No verification codes saved for this site."
            : "No saved passwords for this site.";
        popoverEl.appendChild(empty);
      } else {
        for (const cred of matching) {
          const item = document.createElement("button");
          item.type = "button";
          item.className = "icp-pop-item";
          const title = cred.title || cred.domain || window.location.hostname;
          const totpHtml =
            cred.has_totp && cred.verification_code
              ? `<span class="icp-totp-pill">${escapeHtml(formatTotp(cred.verification_code))}</span>`
              : "";
          item.innerHTML = `
            <div class="icp-pop-icon">${KEY_SVG}</div>
            <div class="icp-pop-meta">
              <div class="icp-pop-title">${escapeHtml(cred.username || title)}</div>
              <div class="icp-pop-sub">${escapeHtml(title)}</div>
            </div>
            ${totpHtml}
          `;
          item.addEventListener("click", async () => {
            let liveTotp = cred.verification_code || "";
            if (kind === "otp" && cred.record_uuid) {
              const fresh = await sendBg({ type: "get_totp", record_uuid: cred.record_uuid });
              if (fresh?.ok && fresh.code) liveTotp = fresh.code;
            }
            fillCredentialIntoPage(
              {
                username: cred.username || "",
                password: cred.password || "",
                totp: liveTotp,
                onlyTotp: kind === "otp",
              },
              input
            );
            hidePopover();
          });
          popoverEl.appendChild(item);
        }
      }

      // Suggest Strong Password option on password / signup fields
      if (kind === "new-password" || kind === "password") {
        if (matching.length > 0) {
          const div = document.createElement("div");
          div.className = "icp-pop-divider";
          popoverEl.appendChild(div);
        }
        const genBtn = document.createElement("button");
        genBtn.type = "button";
        genBtn.className = "icp-pop-item";
        genBtn.innerHTML = `
          <div class="icp-pop-icon">${SPARKLE_SVG}</div>
          <div class="icp-pop-meta">
            <div class="icp-pop-title">Suggest Strong Password</div>
            <div class="icp-pop-sub">Fill a new Apple-style strong password</div>
          </div>
        `;
        genBtn.addEventListener("click", async () => {
          const gen = await sendBg({ type: "generate_password", style: "apple" });
          if (gen?.ok && gen.password) {
            fillCredentialIntoPage({ password: gen.password, onlyPassword: true }, input);
            try {
              await navigator.clipboard.writeText(gen.password);
            } catch {
              // Clipboard write may require permission in some contexts.
            }
          }
          hidePopover();
        });
        popoverEl.appendChild(genBtn);
      }
    }

    sh.appendChild(popoverEl);
    positionPopoverFor(input);
  }

  async function onFocusIn(event) {
    const target = event.target;
    if (!(target instanceof HTMLInputElement)) return;
    const kind = classifyInput(target);
    if (!kind) return;

    const settingsResp = await sendBg({ type: "get_settings" });
    if (settingsResp?.settings?.inlineAutofillEnabled === false) return;

    activeInput = target;
    activeKind = kind;
    showBadgeFor(target);
  }

  function onFocusOut() {
    setTimeout(() => {
      if (document.activeElement !== activeInput) {
        hidePopover();
        hideBadge();
        activeInput = null;
        activeKind = null;
      }
    }, 150);
  }

  function repositionOverlays() {
    if (activeInput) {
      positionBadgeFor(activeInput);
      positionPopoverFor(activeInput);
    }
  }

  // ── 6. Save / Update Password Detection & Banner ──────────────────────────

  let lastPasswordValue = "";
  let lastUsernameValue = "";

  function captureCurrentFormValues(scope) {
    const root = scope || document;
    const inputs = Array.from(root.querySelectorAll("input")).filter(isVisibleInput);
    let user = "";
    let pass = "";
    for (const inp of inputs) {
      const k = classifyInput(inp);
      if ((k === "password" || k === "new-password") && inp.value && !pass) {
        pass = inp.value;
      } else if (k === "username" && inp.value.trim() && !user) {
        user = inp.value.trim();
      }
    }
    return {
      username: user || lastUsernameValue,
      password: pass || lastPasswordValue,
    };
  }

  function showSaveBanner(prompt) {
    if (!prompt || !isTopFrame) return;
    const sh = ensureShadow();
    if (!sh) return;
    if (bannerEl) bannerEl.remove();

    const isUpdate = prompt.mode === "update";
    const el = document.createElement("div");
    el.className = "icp-banner";
    el.innerHTML = `
      <div class="icp-banner-head">
        <div class="icp-pop-icon">${KEY_SVG}</div>
        <div class="icp-banner-title">${isUpdate ? "Update Password?" : "Save Password?"}</div>
        <button class="icp-close-x" data-act="dismiss" aria-label="Close">×</button>
      </div>
      <div class="icp-field">
        <label>Website</label>
        <input class="icp-input" type="text" value="${escapeHtml(prompt.domain || prompt.host)}" readonly />
      </div>
      <div class="icp-field">
        <label>User Name</label>
        <input class="icp-input" data-field="username" type="text" value="${escapeHtml(prompt.username || "")}" placeholder="Username or email" />
      </div>
      <div class="icp-field">
        <label>Password</label>
        <div class="icp-input-row">
          <input class="icp-input" data-field="password" type="password" value="${escapeHtml(prompt.password || "")}" />
          <button type="button" class="icp-btn icp-btn-secondary" data-act="toggle-pw" style="padding:6px 9px;font-size:11px">Show</button>
        </div>
      </div>
      <div class="icp-banner-err" style="display:none"></div>
      <div class="icp-actions">
        <button type="button" class="icp-btn icp-btn-secondary" data-act="dismiss">Not Now</button>
        <button type="button" class="icp-btn icp-btn-primary" data-act="save">${isUpdate ? "Update Password" : "Save Password"}</button>
      </div>
    `;

    const pwInput = el.querySelector("[data-field='password']");
    const userInput = el.querySelector("[data-field='username']");
    const toggleBtn = el.querySelector("[data-act='toggle-pw']");
    const saveBtn = el.querySelector("[data-act='save']");
    const errBox = el.querySelector(".icp-banner-err");

    toggleBtn.addEventListener("click", () => {
      const showing = pwInput.type === "text";
      pwInput.type = showing ? "password" : "text";
      toggleBtn.textContent = showing ? "Show" : "Hide";
    });

    const dismiss = async () => {
      el.remove();
      if (bannerEl === el) bannerEl = null;
      await sendBg({ type: "dismiss_pending_save" });
    };

    el.querySelectorAll("[data-act='dismiss']").forEach((btn) =>
      btn.addEventListener("click", dismiss)
    );

    saveBtn.addEventListener("click", async () => {
      const username = userInput.value.trim();
      const password = pwInput.value;
      if (!password) {
        errBox.textContent = "Password cannot be empty.";
        errBox.style.display = "block";
        return;
      }
      saveBtn.disabled = true;
      saveBtn.textContent = isUpdate ? "Updating…" : "Saving…";
      errBox.style.display = "none";

      const resp = isUpdate
        ? await sendBg({
            type: "update_password",
            uuid: prompt.record_uuid,
            expected_etag: prompt.etag,
            username,
            password,
            title: prompt.title,
          })
        : await sendBg({
            type: "save_password",
            username,
            password,
            title: prompt.title,
          });

      if (resp?.ok) {
        cachedOriginResp = null;
        el.remove();
        if (bannerEl === el) bannerEl = null;
      } else {
        saveBtn.disabled = false;
        saveBtn.textContent = isUpdate ? "Update Password" : "Save Password";
        errBox.textContent = resp?.error || "Failed to save to iCloud Keychain.";
        errBox.style.display = "block";
      }
    });

    bannerEl = el;
    sh.appendChild(el);
  }

  let submitDebounceTimer = null;
  function handlePotentialSubmission(scope) {
    const { username, password } = captureCurrentFormValues(scope);
    if (!password) return;
    clearTimeout(submitDebounceTimer);
    submitDebounceTimer = setTimeout(async () => {
      const resp = await sendBg({
        type: "form_submitted",
        username,
        password,
        title: document.title || window.location.hostname,
      });
      if (resp?.ok && resp.prompt) {
        showSaveBanner(resp.prompt);
      }
    }, 120);
  }

  // ── 7. Messages from Popup / Background ───────────────────────────────────

  api.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "fill_credential") {
      const ok = fillCredentialIntoPage(msg, activeInput);
      sendResponse({ ok });
      return false;
    }
  });

  // ── 8. DOM Initialization ─────────────────────────────────────────────────

  async function initDom() {
    document.addEventListener("focusin", onFocusIn, true);
    document.addEventListener("focusout", onFocusOut, true);
    window.addEventListener("scroll", repositionOverlays, true);
    window.addEventListener("resize", repositionOverlays, true);

    document.addEventListener(
      "input",
      (e) => {
        const el = e.target;
        if (!(el instanceof HTMLInputElement)) return;
        const kind = classifyInput(el);
        if (kind === "password" || kind === "new-password") {
          lastPasswordValue = el.value;
        } else if (kind === "username") {
          lastUsernameValue = el.value.trim();
        }
      },
      true
    );

    document.addEventListener(
      "submit",
      (e) => {
        handlePotentialSubmission(e.target instanceof HTMLFormElement ? e.target : document);
      },
      true
    );

    document.addEventListener(
      "click",
      (e) => {
        const btn = e.target instanceof Element ? e.target.closest("button, input[type='submit']") : null;
        if (btn && lastPasswordValue) {
          handlePotentialSubmission(btn.closest("form") || document);
        }
      },
      true
    );

    // Check if there is a pending Save/Update prompt from a login redirect.
    if (isTopFrame) {
      const pending = await sendBg({ type: "get_pending_save" });
      if (pending?.ok && pending.prompt) {
        showSaveBanner(pending.prompt);
      }
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initDom, { once: true });
  } else {
    initDom();
  }
})();
