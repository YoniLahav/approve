// Two modes, chosen by the URL fragment: #t=<token> (approve) and
// #register=<challenge> (setup). Rendered with textContent only; refuses to
// run in a frame or an in-app browser.
import { CONFIG } from "./config.js";
import { verifyFromServer, challengeFor, b64urlToBytes, bytesToB64url, fingerprintWords } from "./statement.js";

const $ = (id) => document.getElementById(id);
const show = (id, on = true) => { $(id).hidden = !on; };
const status = (text, warn = false) => { const s = $("status"); s.textContent = text; s.className = warn ? "warning" : ""; };

function inAppBrowser() {
  const ua = navigator.userAgent || "";
  if (/Telegram|FBAN|FBAV|Instagram|Line\/|MicroMessenger|; wv\)/i.test(ua)) return true;
  if ("TelegramWebviewProxy" in window || "TelegramWebview" in window || "Telegram" in window) return true;
  // Apps embedding a WKWebView on iOS: WebKit, but no "Safari/" (Safari and Chrome on iOS both have it).
  if (/iPhone|iPad|iPod/.test(ua) && /AppleWebKit/.test(ua) && !/Safari\//.test(ua)) return true;
  return false;
}

function start() {
  // Refuse to run inside a frame (MEDIUM-6). The body stays hidden.
  if (window.top !== window.self) return;
  document.documentElement.classList.add("ok");
  if (inAppBrowser()) {
    status("Open this link in Safari or Chrome.", true);
    return;
  }
  if (!CONFIG || !CONFIG.apiOrigin || !CONFIG.pKey || !CONFIG.rpId) {
    status("Not configured.", true);
    return;
  }
  if (!window.PublicKeyCredential || !navigator.credentials) {
    status("This browser isn't supported. Use Safari or Chrome.", true);
    return;
  }
  const frag = new URLSearchParams(location.hash.slice(1));
  history.replaceState(null, "", location.pathname); // don't keep the token in history
  // A new link opened in this same tab only changes the fragment; start over cleanly.
  window.addEventListener("hashchange", () => location.reload());
  if (frag.has("t")) return approveMode(frag.get("t"));
  if (frag.has("register")) return registerMode(frag.get("register"));
  status("Nothing to approve.");
}

function fmtTime(sec) {
  return new Date(sec * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

async function approveMode(token) {
  if (!/^[A-Za-z0-9_-]{43}$/.test(token || "")) return status("This link isn't valid.", true);
  const url = `${CONFIG.apiOrigin}/pc/approval/${token}`;
  let data;
  try {
    const r = await fetch(url, { cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" });
    if (r.status === 423) return status("Approvals are paused.", true);
    if (!r.ok) return status("This link has expired or was already used.", true);
    data = await r.json();
  } catch {
    return status("Couldn't connect. Try again in a moment.", true);
  }

  let bytes, s;
  try {
    ({ bytes, statement: s } = await verifyFromServer(data, CONFIG.pKey));
  } catch (e) {
    return status(e.message, true);
  }

  $("brief").textContent = s.brief;
  $("sites").textContent = s.sites.join(", ");
  $("away").textContent = s.away
    ? "ON: while it runs, it can be steered from your account without another approval."
    : "off";
  $("profile").textContent = s.profile;
  $("count").textContent = String(s.requestsLastHour);
  $("expires").textContent = fmtTime(s.expiresAt);
  $("taskid").textContent = s.taskId.slice(1, 7);
  const warnings = [];
  if (s.requestsLastHour > 1) warnings.push(`Request ${s.requestsLastHour} in the last hour. If you didn't ask for that many, don't approve.`);
  if (s.away) warnings.push("Away mode is on. Approve only if you asked for it.");
  if (warnings.length) { $("warning").textContent = warnings.join(" "); show("warning"); }
  status("Read all of it. Approve only if it's what you asked for.");
  show("task");

  const now = () => Math.floor(Date.now() / 1000);
  if (s.expiresAt <= now()) { $("approve").disabled = true; status("This request has expired.", true); return; }

  $("decline").onclick = () => {
    show("task", false);
    status("Declined. You can close this page.");
  };
  $("approve").onclick = async () => {
    if (s.expiresAt <= now()) return status("This request has expired.", true);
    $("approve").disabled = true;
    let cred;
    try {
      cred = await navigator.credentials.get({
        publicKey: {
          challenge: await challengeFor(bytes),
          rpId: CONFIG.rpId,
          allowCredentials: (CONFIG.credentials || []).map((c) => ({ type: "public-key", id: b64urlToBytes(c.id), transports: c.transports })),
          userVerification: "required",
          timeout: 120000,
        },
      });
    } catch {
      $("approve").disabled = false;
      return status("Not approved.", true);
    }
    const r = cred.response;
    const body = JSON.stringify({
      rawId: bytesToB64url(cred.rawId),
      clientDataJSON: bytesToB64url(r.clientDataJSON),
      authenticatorData: bytesToB64url(r.authenticatorData),
      signature: bytesToB64url(r.signature),
      ...(r.userHandle ? { userHandle: bytesToB64url(r.userHandle) } : {}),
    });
    try {
      // text/plain: a "simple" request, no preflight needed.
      const p = await fetch(url, { method: "POST", body, headers: { "content-type": "text/plain;charset=UTF-8" }, cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" });
      if (!p.ok) return status("Not accepted (expired or already used).", true);
    } catch {
      return status("Couldn't connect. Not approved.", true);
    }
    show("task", false);
    status("Approved.");
  };
}

async function registerMode(challengeB64) {
  let challenge;
  try { challenge = b64urlToBytes(challengeB64); } catch { return status("This registration link isn't valid.", true); }
  if (challenge.length !== 32) return status("This registration link isn't valid.", true);
  $("title").textContent = "Register a key";
  status("");
  show("register");
  $("create").onclick = async () => {
    $("create").disabled = true;
    let cred;
    try {
      cred = await navigator.credentials.create({
        publicKey: {
          rp: { id: CONFIG.rpId, name: "Approvals" },
          user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "approvals", displayName: "Approvals" },
          challenge,
          pubKeyCredParams: [{ type: "public-key", alg: -7 }], // ES256 only
          authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
          attestation: "none",
          excludeCredentials: (CONFIG.credentials || []).map((c) => ({ type: "public-key", id: b64urlToBytes(c.id) })),
          timeout: 180000,
        },
      });
    } catch (e) {
      $("create").disabled = false;
      return status(`Registration didn't finish (${e?.name || "error"}).`, true);
    }
    const r = cred.response;
    if (typeof r.getPublicKey !== "function" || r.getPublicKeyAlgorithm?.() !== -7) {
      return status("This browser didn't create a supported key. Use Chrome on your computer.", true);
    }
    const words = await fingerprintWords(CONFIG.pKey, new Uint8Array(cred.rawId), new Uint8Array(r.getPublicKey()));
    const blob = "nsreg1." + bytesToB64url(new TextEncoder().encode(JSON.stringify({
      v: 1, type: "registration",
      rawId: bytesToB64url(cred.rawId),
      clientDataJSON: bytesToB64url(r.clientDataJSON),
      attestationObject: bytesToB64url(r.attestationObject),
      transports: typeof r.getTransports === "function" ? r.getTransports() : [],
    })));
    $("words").textContent = words.join(" ");
    $("blob").value = blob;
    show("create", false);
    show("regresult");
    $("copy").onclick = () => navigator.clipboard.writeText(blob).then(() => status("Copied."), () => status("Select the text and copy it by hand."));
  };
}

start();
