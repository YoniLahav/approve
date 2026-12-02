// Checks for the page (browser and Node): exact bytes, signature, challenge, check words.
import { WORDS } from "./words.js";

export const SIGN_PREFIX = "remote-tasks/v1\0";
export const FINGERPRINT_PREFIX = "remote-tasks/v1 pairing\0";
const KEYS = ["v", "type", "taskId", "brief", "power", "sites", "away", "profile", "requestsLastHour", "nonce", "issuedAt", "expiresAt"];
const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();

export function b64urlToBytes(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("not base64url");
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}
export function bytesToB64url(bytes) {
  const u = new Uint8Array(bytes instanceof ArrayBuffer ? bytes : bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength));
  let s = "";
  for (const x of u) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) { out.set(p, i); i += p.length; }
  return out;
};

const FORBIDDEN = /[\p{C}\p{Z}͏ᅟᅠ឴឵᠋-᠏⠀ㅤ︀-️ﾠ\u{E0100}-\u{E01EF}]/u;
export function hasForbiddenChars(s) {
  for (const c of s) if (c !== " " && FORBIDDEN.test(c)) return true;
  return false;
}

export const ALWAYS_DENIED = [
  "github.com", "github.io", "githubusercontent.com", "githubassets.com", "github.dev", "githubcopilot.com",
  "aws.amazon.com", "amazonaws.com", "aws.com", "awsapps.com", "amazoncognito.com", "amazonaws.cn",
  "accounts.google.com", "myaccount.google.com", "passwords.google.com", "security.google.com",
  "admin.google.com", "takeout.google.com", "myactivity.google.com", "payments.google.com", "pay.google.com",
  "families.google.com", "one.google.com", "console.cloud.google.com", "accounts.youtube.com",
  "mail.google.com", "gmail.com", "inbox.google.com", "outlook.com", "outlook.live.com", "outlook.office.com",
  "outlook.office365.com", "hotmail.com", "live.com", "account.microsoft.com", "login.microsoftonline.com",
  "mail.yahoo.com", "login.yahoo.com", "proton.me", "protonmail.com", "icloud.com", "appleid.apple.com",
  "account.apple.com", "fastmail.com", "mail.zoho.com", "tuta.com", "tutanota.com",
  "claude.ai", "claude.com", "anthropic.com", "telegram.org", "web.telegram.org",
  "1password.com", "bitwarden.com", "lastpass.com", "dashlane.com",
];
const HOST = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const goodSite = (h) => typeof h === "string" && HOST.test(h) && !h.startsWith("www.") &&
  !ALWAYS_DENIED.some((d) => h === d || h.endsWith("." + d));

function check(o) {
  const bad = (why) => { throw new Error(`This request isn't valid (${why}). Don't approve it.`); };
  if (!o || typeof o !== "object" || Array.isArray(o)) bad("not an object");
  const keys = Object.keys(o);
  if (keys.length !== KEYS.length || keys.some((k, i) => k !== KEYS[i])) bad("fields");
  if (o.v !== 1 || o.type !== "task" || o.power !== "browser") bad("kind");
  if (typeof o.taskId !== "string" || !/^t[a-z0-9]{12,40}$/.test(o.taskId)) bad("task ID");
  if (typeof o.brief !== "string" || !o.brief.trim() || o.brief !== o.brief.trim() || [...o.brief].length > 2000) bad("brief");
  if (hasForbiddenChars(o.brief)) bad("hidden or control characters in the brief");
  if (!Array.isArray(o.sites) || !o.sites.length || o.sites.length > 10 || !o.sites.every(goodSite) || new Set(o.sites).size !== o.sites.length) bad("sites");
  if (typeof o.away !== "boolean") bad("away");
  if (typeof o.profile !== "string" || !/^[a-z0-9-]{1,32}$/.test(o.profile)) bad("profile");
  if (!Number.isSafeInteger(o.requestsLastHour) || o.requestsLastHour < 1) bad("request count");
  if (typeof o.nonce !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(o.nonce)) bad("nonce");
  if (!Number.isSafeInteger(o.issuedAt) || !Number.isSafeInteger(o.expiresAt) || o.expiresAt !== o.issuedAt + 600) bad("times");
}

export function canonicalJson(o) {
  check(o);
  const s = JSON.stringify;
  return `{"v":1,"type":"task","taskId":${s(o.taskId)},"brief":${s(o.brief)},"power":"browser",` +
    `"sites":[${o.sites.map((x) => s(x)).join(",")}],"away":${o.away ? "true" : "false"},"profile":${s(o.profile)},` +
    `"requestsLastHour":${o.requestsLastHour},"nonce":${s(o.nonce)},"issuedAt":${o.issuedAt},"expiresAt":${o.expiresAt}}`;
}

export function parseStatement(bytes) {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  const o = JSON.parse(text);
  if (canonicalJson(o) !== text) throw new Error("This request isn't in its exact form. Don't approve it.");
  return o;
}

export async function importP(jwk) {
  return subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
}
export async function verifyP(bytes, sig, pKey) {
  return subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pKey, sig, concat(enc.encode(SIGN_PREFIX), bytes));
}
export async function challengeFor(bytes) {
  return new Uint8Array(await subtle.digest("SHA-256", bytes));
}

export async function verifyFromServer({ statement, signature }, pJwk) {
  const bytes = b64urlToBytes(statement);
  const sig = b64urlToBytes(signature);
  if (sig.length !== 64 || !(await verifyP(bytes, sig, await importP(pJwk)))) {
    throw new Error("This request isn't signed by your key. Don't approve it.");
  }
  return { bytes, statement: parseStatement(bytes) };
}

export async function fingerprintWords(pJwk, credentialIdBytes, credentialSpki) {
  const pSpki = new Uint8Array(await subtle.exportKey("spki", await importP(pJwk)));
  const h = new Uint8Array(await subtle.digest("SHA-256",
    concat(enc.encode(FINGERPRINT_PREFIX), pSpki, new Uint8Array(credentialIdBytes), new Uint8Array(credentialSpki))));
  return [...h.subarray(0, 10)].map((b) => WORDS[b]);
}
