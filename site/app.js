// FindHash landing page. Everything here runs in the browser with Web Crypto; nothing typed is sent anywhere.
// The token code mirrors src/FindHash.Core/Encryption/Vault.cs, so tokens open in the app and the CLI and back.
"use strict";

const REPO = "bseptember/findhash";
const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });
const $ = (id) => document.getElementById(id);

// ---------- Tabs ----------

function setupTabs() {
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  const select = (tab, focus) => {
    for (const t of tabs) {
      const on = t === tab;
      t.setAttribute("aria-selected", String(on));
      t.tabIndex = on ? 0 : -1;
      $(t.getAttribute("aria-controls")).hidden = !on;
    }
    if (focus) tab.focus();
  };
  tabs.forEach((tab, i) => {
    tab.addEventListener("click", () => select(tab, false));
    tab.addEventListener("keydown", (e) => {
      const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
      if (step) {
        e.preventDefault();
        select(tabs[(i + step + tabs.length) % tabs.length], true);
      }
    });
  });
  return (id) => select($(id), false);
}

// ---------- Hash demo ----------

const ALGORITHMS = [
  { name: "SHA-256", web: "SHA-256", rate: 2.2e10 },
  { name: "SHA-512", web: "SHA-512", rate: 7e9 },
  { name: "SHA-1", web: "SHA-1", rate: 5e10, broken: true },
];

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

async function digest(alg, text, key) {
  const data = enc.encode(text);
  if (key === null) return hex(await crypto.subtle.digest(alg.web, data));
  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: alg.web }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", k, data));
}

// Same wording and thresholds as src/FindHash.Core/Insights/InputInsights.cs.
function formatCount(v) {
  if (v < 1e3) return Math.round(v).toLocaleString("en");
  if (v < 1e6) return `${+(v / 1e3).toFixed(1)} thousand`;
  if (v < 1e9) return `${+(v / 1e6).toFixed(1)} million`;
  if (v < 1e12) return `${+(v / 1e9).toFixed(1)} billion`;
  if (v < 1e15) return `${+(v / 1e12).toFixed(1)} trillion`;
  return `10^${Math.round(Math.log10(v))}`;
}

function formatDuration(s) {
  const about = (n, unit) => {
    const r = Math.max(1, Math.round(n));
    return r === 1 ? `about a${unit === "hour" ? "n" : ""} ${unit}` : `about ${formatCount(r)} ${unit}s`;
  };
  if (s < 1) return "under a second";
  if (s < 90) return about(s, "second");
  if (s < 90 * 60) return about(s / 60, "minute");
  if (s < 36 * 3600) return about(s / 3600, "hour");
  if (s < 365 * 86400) return about(s / 86400, "day");
  if (s < 1e6 * 365 * 86400) return about(s / (365 * 86400), "year");
  return "longer than a million years";
}

function insight(input, keyed) {
  const value = input.trim();
  if (!value) return null;
  if (keyed) {
    return { safe: true, title: "Protected by your key", detail: "HMAC needs the secret key to test a guess, so this hash cannot be reversed by enumeration. Keep the key secret." };
  }
  const rate = ALGORITHMS[0].rate;
  const digits = (value.match(/[0-9]/g) || []).length;
  if (/^\+?[\d\s().-]{4,24}$/.test(value) && digits >= 4) {
    const space = 10 ** digits;
    return { title: `${digits} digits: only ${formatCount(space)} possibilities`, detail: `One GPU tries every ${digits}-digit SHA-256 hash in ${formatDuration(space / rate)}. Hashing alone does not hide it: turn on a keyed hash (HMAC).` };
  }
  if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value)) {
    return { title: "Email addresses are guessable", detail: "Attackers hash billions of leaked and marketing addresses and look for a match. Use a keyed hash (HMAC) for pseudonymization." };
  }
  if (value.length <= 24 && /^\p{L}[\p{L}\s'.-]*$/u.test(value)) {
    return { title: "Names and words are in every wordlist", detail: "Common names and dictionary words fall to a dictionary attack in milliseconds. Use a keyed hash (HMAC)." };
  }
  let pool = 0;
  if (/[a-z]/.test(value)) pool += 26;
  if (/[A-Z]/.test(value)) pool += 26;
  if (/[0-9]/.test(value)) pool += 10;
  if (/[^A-Za-z0-9]/.test(value)) pool += 33;
  const bits = value.length * Math.log2(Math.max(pool, 2));
  return bits < 64
    ? { title: `About ${Math.round(bits)} bits of entropy`, detail: `Brute force over this character set takes ${formatDuration(2 ** bits / rate)} on one GPU, or less with smart guessing.` }
    : { safe: true, title: "Hard to brute-force", detail: "High-entropy input. If it identifies a person, a keyed hash (HMAC) is still the right tool." };
}

function setupHash() {
  const input = $("hash-input"), on = $("hmac-on"), key = $("hmac-key"), out = $("digests"), note = $("insight");
  let run = 0;
  const update = async () => {
    const mine = ++run;
    const text = input.value;
    const k = on.checked ? key.value : null;
    const rows = await Promise.all(ALGORITHMS.map(async (a) => [a, await digest(a, text, k)]));
    if (mine !== run) return;
    out.replaceChildren(...rows.flatMap(([a, d]) => {
      const dt = document.createElement("dt");
      dt.textContent = on.checked ? `HMAC-${a.name}` : a.name;
      const dd = document.createElement("dd");
      dd.textContent = d;
      if (a.broken) {
        const tag = document.createElement("span");
        tag.className = "tag broken";
        tag.textContent = "broken";
        dd.append(tag);
      }
      return [dt, dd];
    }));
    const i = insight(text, on.checked && key.value.length > 0);
    note.className = "insight" + (i && i.safe ? " safe" : "");
    note.replaceChildren();
    if (i) {
      const b = document.createElement("strong");
      b.textContent = i.title + ". ";
      note.append(b, i.detail);
    }
  };
  input.addEventListener("input", update);
  key.addEventListener("input", update);
  on.addEventListener("change", () => { key.disabled = !on.checked; update(); });
  update();
}

// ---------- Vault: fh1 tokens ----------

const PREFIX = "fh1.";
const VERSION = 1, KDF_PBKDF2_SHA256 = 1, SALT = 16, NONCE = 12, TAG = 16, HEADER = 2 + 4 + SALT + NONCE;
const ITERATIONS = 600000, MIN_ITER = 100000, MAX_ITER = 10000000;
const TEXT_TYPE = 1, RECORD_TYPE = 2;

function b64url(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function unb64url(text) {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("The token contains characters that are not Base64Url.");
  const s = text.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(s + "=".repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

async function deriveKey(passphrase, salt, iterations) {
  const base = await crypto.subtle.importKey("raw", enc.encode(passphrase.normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

async function seal(text, passphrase) {
  const body = enc.encode(text);
  const plain = new Uint8Array(1 + body.length);
  plain[0] = TEXT_TYPE;
  plain.set(body, 1);
  const header = new Uint8Array(HEADER);
  header[0] = VERSION;
  header[1] = KDF_PBKDF2_SHA256;
  new DataView(header.buffer).setUint32(2, ITERATIONS, false);
  crypto.getRandomValues(header.subarray(6, 6 + SALT + NONCE));
  const key = await deriveKey(passphrase, header.subarray(6, 6 + SALT), ITERATIONS);
  const sealed = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: header.subarray(6 + SALT), additionalData: header, tagLength: 128 }, key, plain));
  const token = new Uint8Array(HEADER + sealed.length);
  token.set(header);
  token.set(sealed, HEADER);
  return PREFIX + b64url(token);
}

class BadToken extends Error {}
class WrongKey extends Error {}

function parse(token) {
  const compact = token.replace(/\s+/g, "");
  if (!compact.startsWith(PREFIX)) throw new BadToken(`Not a FindHash token: it should start with "${PREFIX}".`);
  let data;
  try { data = unb64url(compact.slice(PREFIX.length)); } catch (e) { throw new BadToken(e.message); }
  if (data.length < HEADER + TAG) throw new BadToken("The token is too short: it may have been cut off when copied.");
  if (data[0] !== VERSION) throw new BadToken(`Unsupported token version ${data[0]}.`);
  if (data[1] !== KDF_PBKDF2_SHA256) throw new BadToken(`Unsupported key-derivation function ${data[1]}.`);
  const iterations = new DataView(data.buffer, data.byteOffset).getUint32(2, false);
  if (iterations < MIN_ITER || iterations > MAX_ITER) throw new BadToken(`Refusing an iteration count of ${iterations.toLocaleString("en")}: outside the safe range.`);
  return { data, iterations, plaintextBytes: data.length - HEADER - TAG };
}

async function open(token, passphrase) {
  const { data, iterations } = parse(token);
  const header = data.subarray(0, HEADER);
  const key = await deriveKey(passphrase, header.subarray(6, 6 + SALT), iterations);
  let plain;
  try {
    plain = new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: header.subarray(6 + SALT), additionalData: header, tagLength: 128 }, key, data.subarray(HEADER)));
  } catch {
    throw new WrongKey("Wrong passphrase, or the token has been tampered with.");
  }
  if (plain.length === 0) throw new BadToken("The decrypted payload is empty.");
  const body = plain.subarray(1);
  if (plain[0] === TEXT_TYPE) return { text: dec.decode(body) };
  if (plain[0] === RECORD_TYPE) {
    const fields = JSON.parse(dec.decode(body));
    if (!Array.isArray(fields)) throw new BadToken("The decrypted record is not valid JSON.");
    return { fields: fields.map((f) => ({ label: String(f.label ?? ""), value: String(f.value ?? "") })) };
  }
  throw new BadToken(`Unknown payload type ${plain[0]}: made by a newer FindHash?`);
}

// ---------- Encrypt / decrypt demos ----------

function verdict(el, kind, title, detail) {
  el.className = "verdict " + kind;
  el.replaceChildren();
  const b = document.createElement("strong");
  b.textContent = title;
  el.append(b);
  if (detail) el.append(document.createElement("br"), detail);
}

function showToken(codeEl, token, original) {
  codeEl.replaceChildren();
  if (!original) { codeEl.textContent = token; return; }
  let i = 0;
  while (i < token.length && token[i] === original[i]) i++;
  let j = token.length;
  while (j > i && token[j - 1] === original[j - 1]) j--;
  const mark = document.createElement("mark");
  mark.className = "flipped";
  mark.textContent = token.slice(i, j);
  codeEl.append(token.slice(0, i), mark, token.slice(j));
}

function setupVault(selectTab) {
  let current = null;
  const go = $("enc-go"), status = $("enc-status"), out = $("enc-out"), code = $("enc-token"), result = $("tamper-result");

  go.addEventListener("click", async () => {
    const pass = $("enc-pass").value;
    if (!pass) { status.textContent = "A passphrase is required."; return; }
    go.disabled = true;
    status.textContent = "Deriving a key with 600,000 PBKDF2 rounds…";
    try {
      const t0 = performance.now();
      current = await seal($("enc-text").value, pass);
      status.textContent = `Sealed in ${Math.round(performance.now() - t0)} ms. Each guess at the passphrase costs an attacker the same work.`;
      out.hidden = false;
      showToken(code, current);
      result.className = "verdict";
      result.replaceChildren();
    } finally {
      go.disabled = false;
    }
  });

  $("enc-copy").addEventListener("click", async (e) => {
    if (!current) return;
    try { await navigator.clipboard.writeText(current); e.target.textContent = "Copied"; } catch { e.target.textContent = "Select and copy"; }
    setTimeout(() => (e.target.textContent = "Copy"), 1600);
  });

  $("enc-tamper").addEventListener("click", async (e) => {
    if (!current) return;
    const { data } = parse(current);
    const bodyLength = data.length - HEADER - TAG;
    const span = bodyLength > 0 ? bodyLength : TAG;
    const byte = HEADER + Math.floor(Math.random() * span);
    const bit = Math.floor(Math.random() * 8);
    const copy = data.slice();
    copy[byte] ^= 1 << bit;
    const tampered = PREFIX + b64url(copy);
    showToken(code, tampered, current);
    e.target.disabled = true;
    try {
      await open(tampered, $("enc-pass").value);
      verdict(result, "bad", "Unexpected: the tampered token opened.");
    } catch (err) {
      const where = bodyLength > 0 ? `ciphertext byte ${byte - HEADER}` : `tag byte ${byte - HEADER}`;
      verdict(result, "good", "Tampering detected: nothing was decrypted.",
        `Bit ${bit} of ${where} was flipped. The authentication tag no longer verifies, so AES-GCM refuses to return a single byte. ${err instanceof WrongKey ? "" : err.message}`.trim());
    } finally {
      e.target.disabled = false;
    }
  });

  $("enc-open").addEventListener("click", () => {
    if (!current) return;
    $("dec-token").value = current;
    $("dec-pass").value = $("enc-pass").value;
    $("dec-out").replaceChildren();
    $("dec-out").className = "verdict";
    describe();
    selectTab("tab-decrypt");
  });

  const info = $("dec-info");
  const describe = () => {
    const t = $("dec-token").value.trim();
    if (!t) { info.textContent = ""; return; }
    try {
      const p = parse(t);
      info.textContent = `AES-256-GCM · PBKDF2-HMAC-SHA256 × ${p.iterations.toLocaleString("en")} · ${p.plaintextBytes} bytes sealed`;
    } catch (err) {
      info.textContent = err.message;
    }
  };
  $("dec-token").addEventListener("input", describe);

  const dgo = $("dec-go"), dout = $("dec-out");
  dgo.addEventListener("click", async () => {
    const token = $("dec-token").value, pass = $("dec-pass").value;
    if (!token.trim()) { verdict(dout, "bad", "Paste a token first."); return; }
    if (!pass) { verdict(dout, "bad", "Passphrase needed", "Enter the passphrase this token was made with."); return; }
    dgo.disabled = true;
    verdict(dout, "", "Deriving the key…");
    try {
      const r = await open(token, pass);
      verdict(dout, "good", "Decrypted, and the authentication tag verified.");
      if (r.text !== undefined) {
        const pre = document.createElement("pre");
        pre.textContent = r.text;
        dout.append(pre);
      } else {
        const dl = document.createElement("dl");
        dl.className = "fields";
        for (const f of r.fields) {
          const dt = document.createElement("dt"); dt.textContent = f.label;
          const dd = document.createElement("dd"); dd.textContent = f.value;
          dl.append(dt, dd);
        }
        dout.append(dl);
      }
    } catch (err) {
      verdict(dout, "bad", err instanceof WrongKey ? "Could not decrypt" : "Not a valid token", err.message);
    } finally {
      dgo.disabled = false;
    }
  });
}

// ---------- Downloads from the latest GitHub release ----------

const DOWNLOADS = {
  windows: [["Desktop app", /^FindHash-.+-win-x64\.zip$/], ["Command line", /^findhash-cli-.+-win-x64\.zip$/]],
  mac: [["Desktop app", /^FindHash-.+-osx-arm64\.zip$/], ["Command line", /^findhash-cli-.+-osx-arm64\.tar\.gz$/]],
  linux: [["Desktop app", /^FindHash-.+-linux-x64\.tar\.gz$/], ["Command line", /^findhash-cli-.+-linux-x64\.tar\.gz$/]],
};

function detectOs() {
  const p = ((navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent).toLowerCase();
  if (p.includes("win")) return "windows";
  if (p.includes("mac")) return "mac";
  if (p.includes("linux") && !/android/i.test(navigator.userAgent)) return "linux";
  return null;
}

const mb = (bytes) => `${(bytes / 1048576).toFixed(1)} MB`;

async function setupDownloads() {
  const summary = $("release-summary");
  const os = detectOs();
  if (os) document.querySelector(`.dl[data-os="${os}"]`).classList.add("mine");

  const fallback = (message) => {
    summary.textContent = message;
    for (const box of document.querySelectorAll(".dl .links")) {
      const a = document.createElement("a");
      a.className = "btn ghost small";
      a.href = `https://github.com/${REPO}/releases`;
      a.textContent = "See all releases";
      box.replaceChildren(a);
    }
  };

  let release;
  try {
    const r = await fetch(`https://api.github.com/repos/${REPO}/releases/latest`, { headers: { Accept: "application/vnd.github+json" } });
    if (r.status === 404) return fallback("The first 2.0 release is on its way. Until then, build from source below; it takes one command.");
    if (!r.ok) return fallback("Couldn't reach GitHub just now. The downloads are on the Releases page.");
    release = await r.json();
  } catch {
    return fallback("Couldn't reach GitHub just now. The downloads are on the Releases page.");
  }

  const date = new Date(release.published_at).toLocaleDateString("en", { year: "numeric", month: "long", day: "numeric" });
  summary.textContent = `${release.name || release.tag_name}, released ${date}.`;
  const assets = release.assets || [];
  for (const [key, items] of Object.entries(DOWNLOADS)) {
    const box = document.querySelector(`.dl[data-os="${key}"] .links`);
    const links = [];
    for (const [label, pattern] of items) {
      const asset = assets.find((a) => pattern.test(a.name));
      if (!asset) continue;
      const a = document.createElement("a");
      a.className = "btn small " + (key === os && label === "Desktop app" ? "primary" : "ghost");
      a.href = asset.browser_download_url;
      a.textContent = `${label} · ${mb(asset.size)}`;
      links.push(a);
    }
    if (!links.length) {
      const span = document.createElement("span");
      span.className = "muted";
      span.textContent = "Not in this release.";
      links.push(span);
    }
    box.replaceChildren(...links);
  }
  const sums = assets.find((a) => a.name === "SHA256SUMS");
  if (sums) {
    const a = document.createElement("a");
    a.href = sums.browser_download_url;
    a.textContent = "SHA256SUMS";
    summary.append(" Checksums: ", a, ".");
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const selectTab = setupTabs();
  setupHash();
  setupVault(selectTab);
  setupDownloads();
});
