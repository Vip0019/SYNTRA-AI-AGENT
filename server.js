// SYNTRA server: zero dependencies, Node 20+.
// 1) /api/messages  -> protected bridge to the free Google Gemini API (your key stays here)
// 2) /api/fetch     -> reads any PUBLIC web page/API, with SSRF protection
// 3) serves the SYNTRA front end from ./public
import http from "node:http";
import https from "node:https";
import dns from "node:dns";
import net from "node:net";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const PUB = path.join(path.dirname(fileURLToPath(import.meta.url)), "public");
const PORT = +process.env.PORT || 3000;
const KEY = process.env.GEMINI_API_KEY || "";
const CODE = process.env.ACCESS_CODE || "";
const MODEL = process.env.GEMINI_MODEL || "gemini-3.8-flash";               // main brain (free tier)
const SEARCH_MODEL = process.env.GEMINI_SEARCH_MODEL || "gemini-2.5-flash-lite"; // live web search (free grounding)
const GEM = (process.env.GEMINI_BASE || "https://generativelanguage.googleapis.com/v1beta") + "/models/";
const ORIGINS = (process.env.ALLOWED_ORIGINS || "").split(",").map(s => s.trim()).filter(Boolean);
if (!KEY) console.warn("WARNING: GEMINI_API_KEY is not set; /api/messages will fail.");
if (!CODE) console.warn("WARNING: ACCESS_CODE is not set; anyone with the URL can spend your API credits.");

const SEC = {
  "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-frame-options": "SAMEORIGIN",
  "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; worker-src blob:"
};
const send = (res, code, obj) => { res.writeHead(code, { "content-type": "application/json", "cache-control": "no-store", ...SEC }); res.end(JSON.stringify(obj)); };

// ---- rate limit, auth, origin ----
const hits = new Map();
function limited(ip, bucket, max, ms) {
  const k = bucket + ip, now = Date.now(), h = (hits.get(k) || []).filter(t => now - t < ms);
  if (h.length >= max) { hits.set(k, h); return true; }
  h.push(now); hits.set(k, h); return false;
}
setInterval(() => { const n = Date.now(); for (const [k, h] of hits) if (!h.length || n - h[h.length - 1] > 3600000) hits.delete(k); }, 600000).unref();
const clientIp = req => process.env.TRUST_PROXY ? (String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() || req.socket.remoteAddress) : req.socket.remoteAddress;
function authed(req) {
  if (!CODE) return true;
  const a = Buffer.from(String(req.headers["x-access-code"] || "")), b = Buffer.from(CODE);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function originOk(req) {
  const o = req.headers.origin; if (!o) return true;
  if (ORIGINS.length) return ORIGINS.includes(o);
  try { return new URL(o).host === req.headers.host; } catch { return false; }
}
const readBody = (req, max = 2e6) => new Promise((ok, bad) => {
  let n = 0; const c = [];
  req.on("data", d => { n += d.length; if (n > max) { bad(new Error("too_large")); req.destroy(); } else c.push(d); });
  req.on("end", () => ok(Buffer.concat(c).toString())); req.on("error", bad);
});

// ---- /api/messages: Gemini bridge (speaks the simple block format index.html uses) ----
async function gem(model, body) {
  const r = await fetch(GEM + encodeURIComponent(model) + ":generateContent", {
    method: "POST", signal: AbortSignal.timeout(110000),
    headers: { "content-type": "application/json", "x-goog-api-key": KEY }, body: JSON.stringify(body)
  });
  let j = {}; try { j = await r.json(); } catch {}
  if (!r.ok) { const e = new Error((j.error && j.error.message) || "upstream error"); e.status = r.status; throw e; }
  return j;
}
const ptxt = c => ((c && c.content && c.content.parts) || []).map(p => (p.thought ? "" : p.text || "")).join("").trim();
const psrc = c => ((c && c.groundingMetadata && c.groundingMetadata.groundingChunks) || []).map(x => x.web).filter(Boolean).map(w => ({ url: w.uri, title: w.title || w.uri }));
async function gSearch(q) {   // live Google Search grounding
  const c = ((await gem(SEARCH_MODEL, {
    contents: [{ role: "user", parts: [{ text: "Search the web and report the key facts for: " + q + ". Be concise, factual and current. Name the sources." }] }],
    tools: [{ google_search: {} }], generationConfig: { maxOutputTokens: 2048 }
  })).candidates || [])[0];
  return { text: ptxt(c) || "No results.", sources: psrc(c) };
}
function toContents(msgs) {
  const names = {};
  msgs.forEach(m => Array.isArray(m.content) && m.content.forEach(b => { if (b && b.type === "tool_use") names[b.id] = { name: b.name, gid: b.gid }; }));
  const out = [];
  for (const m of msgs) {
    const role = m.role === "assistant" ? "model" : "user";
    if (typeof m.content === "string") { if (m.content) out.push({ role, parts: [{ text: m.content }] }); continue; }
    const parts = [];
    for (const b of Array.isArray(m.content) ? m.content : []) {
      if (!b) continue;
      if (b.type === "text" && b.text) parts.push({ text: b.text });
      else if (b.type === "tool_use") { const p = { functionCall: { name: b.name, args: b.input || {}, ...(b.gid ? { id: b.gid } : {}) } }; if (b.sig) p.thoughtSignature = b.sig; parts.push(p); }
      else if (b.type === "tool_result") { const n = names[b.tool_use_id] || { name: "tool" }; parts.push({ functionResponse: { name: n.name, response: b.is_error ? { error: String(b.content) } : { result: String(b.content) }, ...(n.gid ? { id: n.gid } : {}) } }); }
    }
    if (parts.length) out.push({ role, parts });
  }
  return out;
}
const clean = s => {
  if (Array.isArray(s)) return s.map(clean);
  if (!s || typeof s !== "object") return s;
  const o = {}; for (const [k, v] of Object.entries(s)) if (!["additionalProperties", "$schema"].includes(k)) o[k] = clean(v);
  if (Array.isArray(o.required) && !o.required.length) delete o.required;
  return o;
};
const decl = t => { const p = clean(t.input_schema || {}); const d = { name: t.name, description: t.description || t.name }; if (p.properties && Object.keys(p.properties).length) d.parameters = p; return d; };
function answer(res, parts, sources, finish) {
  const content = [];
  for (const p of parts) {
    if (p.thought) continue;
    if (p.text) content.push({ type: "text", text: p.text });
    else if (p.functionCall) { const f = p.functionCall; content.push({ type: "tool_use", id: f.id || "call_" + crypto.randomBytes(6).toString("hex"), name: f.name, input: f.args || {}, ...(f.id ? { gid: f.id } : {}), ...(p.thoughtSignature ? { sig: p.thoughtSignature } : {}) }); }
  }
  const seen = new Set(), src = sources.filter(x => x.url && !seen.has(x.url) && seen.add(x.url));
  if (src.length) content.push({ type: "web_search_tool_result", content: src });
  if (!content.some(b => b.type === "text" || b.type === "tool_use")) content.unshift({ type: "text", text: "(No answer was returned" + (finish ? ": " + finish : "") + ")" });
  send(res, 200, { content, stop_reason: content.some(b => b.type === "tool_use") ? "tool_use" : "end_turn" });
}
async function messages(req, res) {
  let b; try { b = JSON.parse(await readBody(req)); } catch { return send(res, 400, { error: "bad_json" }); }
  if (!Array.isArray(b.messages) || !b.messages.length || b.messages.length > 80) return send(res, 400, { error: "bad_messages" });
  const tl = (Array.isArray(b.tools) ? b.tools : []).slice(0, 20).filter(t => t && typeof t === "object");
  const wantSearch = tl.some(t => t.type === "web_search_20250305");
  const custom = tl.filter(t => !t.type && typeof t.name === "string" && t.name !== "web_search").map(t => ({ ...t, name: t.name.slice(0, 64), description: String(t.description || "").slice(0, 1500) }));
  const contents = toContents(b.messages);
  if (!contents.length) return send(res, 400, { error: "bad_messages" });
  const sources = [];
  try {
    if (b.tier === "quick" && wantSearch && !custom.length) {      // fast path: one grounded call
      const c = ((await gem(SEARCH_MODEL, { contents, tools: [{ google_search: {} }], generationConfig: { maxOutputTokens: 4096 } })).candidates || [])[0];
      return answer(res, ((c && c.content && c.content.parts) || []), psrc(c), c && c.finishReason);
    }
    const fd = custom.map(decl);
    if (wantSearch) fd.push({ name: "web_search", description: "Search the live web (Google) for current information anywhere in the world. Returns a summary with sources.", parameters: { type: "object", properties: { query: { type: "string" } }, required: ["query"] } });
    for (let i = 0; i < 5; i++) {
      const j = await gem(MODEL, { contents, ...(fd.length ? { tools: [{ functionDeclarations: fd }] } : {}), generationConfig: { maxOutputTokens: 8192 } });
      const c = (j.candidates || [])[0], parts = (c && c.content && c.content.parts) || [];
      const calls = parts.filter(p => p.functionCall);
      if (calls.some(p => p.functionCall.name === "web_search") && i < 4) {   // run searches here, then continue
        contents.push({ role: "model", parts });
        const rs = await Promise.all(calls.map(async p => {
          const f = p.functionCall, id = f.id ? { id: f.id } : {};
          if (f.name !== "web_search") return { functionResponse: { name: f.name, response: { error: "Not run yet. Call it again after the search results." }, ...id } };
          try { const s = await gSearch(String((f.args || {}).query || "").slice(0, 300)); sources.push(...s.sources); return { functionResponse: { name: f.name, response: { result: s.text }, ...id } }; }
          catch (e) { return { functionResponse: { name: f.name, response: { error: "Search failed: " + e.message }, ...id } }; }
        }));
        contents.push({ role: "user", parts: rs }); continue;
      }
      return answer(res, parts, sources, c && c.finishReason);
    }
  } catch (e) {
    console.error("Gemini error:", e.status, e.message);
    send(res, e.status === 429 ? 429 : 502, { error: e.status === 429 ? "rate_limited" : "upstream_failed", detail: String(e.message || "").slice(0, 160) });
  }
}

// ---- /api/fetch: read any PUBLIC http(s) URL safely ----
function isPrivate(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0);
  }
  const l = ip.toLowerCase();
  if (l.startsWith("::ffff:")) return isPrivate(l.slice(7));
  return l === "::" || l === "::1" || /^f[cd]/.test(l) || l.startsWith("fe8") || l.startsWith("fe9") || l.startsWith("fea") || l.startsWith("feb");
}
function guardedLookup(host, opts, cb) {   // checks the IP at connect time (stops DNS rebinding)
  dns.lookup(host, { all: true, verbatim: true }, (err, addrs) => {
    if (err) return cb(err);
    if (!addrs.length || addrs.some(a => isPrivate(a.address))) return cb(new Error("blocked address"));
    if (opts && opts.all) return cb(null, addrs);
    cb(null, addrs[0].address, addrs[0].family);
  });
}
function checkUrl(s) {
  const u = new URL(s);
  if (!["http:", "https:"].includes(u.protocol)) throw new Error("only http(s) allowed");
  if (u.username || u.password) throw new Error("credentials in URL not allowed");
  if (!["", "80", "443", "8080", "8443"].includes(u.port)) throw new Error("port not allowed");
  const h = u.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(h) && isPrivate(h)) throw new Error("blocked address");
  if (/^(localhost|.*\.local|.*\.internal)$/i.test(h)) throw new Error("blocked address");
  return u;
}
const getOnce = s => new Promise((ok, bad) => {
  let u; try { u = checkUrl(s); } catch (e) { return bad(e); }
  const req = (u.protocol === "https:" ? https : http).request(u, {
    method: "GET", lookup: guardedLookup, timeout: 8000,
    headers: { "user-agent": "SyntraBot/1.0", accept: "text/html,application/json,text/plain,application/xml;q=0.9,*/*;q=0.5", "accept-encoding": "identity" }
  }, ok);
  req.on("timeout", () => req.destroy(new Error("timeout"))); req.on("error", bad); req.end();
});
async function getPublic(s) {
  for (let i = 0; i < 4; i++) {
    const r = await getOnce(s);
    if ([301, 302, 303, 307, 308].includes(r.statusCode) && r.headers.location) { r.resume(); s = new URL(r.headers.location, s).href; continue; }
    return r;
  }
  throw new Error("too many redirects");
}
const readLimited = (r, max) => new Promise((ok, bad) => {
  let n = 0; const c = [];
  r.on("data", d => { n += d.length; if (n > max) { r.destroy(); ok(Buffer.concat(c)); } else c.push(d); });
  r.on("end", () => ok(Buffer.concat(c))); r.on("error", bad);
});
const toText = h => h.replace(/<(script|style|noscript|svg|nav|footer|header)[\s\S]*?<\/\1>/gi, " ").replace(/<!--[\s\S]*?-->/g, " ")
  .replace(/<\/(p|div|li|h[1-6]|tr)>|<br\s*\/?>/gi, "\n").replace(/<[^>]+>/g, " ")
  .replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'")
  .replace(/[ \t]+/g, " ").replace(/\n\s*\n+/g, "\n").trim();
async function fetchApi(u, res) {
  const target = u.searchParams.get("url") || "";
  if (!target || target.length > 2000) return send(res, 400, { error: "missing or invalid url" });
  try {
    const r = await getPublic(target);
    const type = String(r.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
    if (!/^(text\/|application\/(json|xml|xhtml\+xml|rss\+xml|atom\+xml|ld\+json))/.test(type)) { r.resume(); return send(res, 415, { error: "unsupported content type: " + (type || "unknown") }); }
    let text = (await readLimited(r, 1e6)).toString("utf8");
    if (type.includes("html")) text = toText(text);
    send(res, 200, { url: target, status: r.statusCode, contentType: type, text: text.slice(0, 12000), truncated: text.length > 12000 });
  } catch (e) { send(res, 502, { error: String(e.message || "fetch failed").slice(0, 120) }); }
}

// ---- static files ----
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".json": "application/json" };
function serveStatic(pathname, req, res) {
  if (!["GET", "HEAD"].includes(req.method)) return send(res, 405, { error: "method_not_allowed" });
  let p; try { p = decodeURIComponent(pathname); } catch { return send(res, 400, { error: "bad_path" }); }
  const f = path.normalize(path.join(PUB, p === "/" ? "/index.html" : p));
  if (!f.startsWith(PUB + path.sep) || !fs.existsSync(f) || !fs.statSync(f).isFile()) return send(res, 404, { error: "not_found" });
  res.writeHead(200, { "content-type": TYPES[path.extname(f)] || "application/octet-stream", ...SEC });
  if (req.method === "HEAD") return res.end();
  fs.createReadStream(f).pipe(res);
}

http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, "http://x"), ip = clientIp(req);
    if (u.pathname.startsWith("/api/")) {
      if (u.pathname === "/api/health") return send(res, 200, { ok: true });
      if (!originOk(req)) return send(res, 403, { error: "forbidden_origin" });
      if (!authed(req)) return send(res, 401, { error: "access_code_required" });
      if (u.pathname === "/api/messages" && req.method === "POST") return limited(ip, "m", 30, 60000) ? send(res, 429, { error: "rate_limited" }) : await messages(req, res);
      if (u.pathname === "/api/fetch" && req.method === "GET") return limited(ip, "f", 60, 60000) ? send(res, 429, { error: "rate_limited" }) : await fetchApi(u, res);
      return send(res, 404, { error: "not_found" });
    }
    serveStatic(u.pathname, req, res);
  } catch { if (!res.headersSent) send(res, 500, { error: "server_error" }); }
}).listen(PORT, () => console.log("SYNTRA running on http://localhost:" + PORT));
