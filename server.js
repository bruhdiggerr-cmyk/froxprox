"use strict";
const http = require("http");
const dns = require("dns").promises;
const net = require("net");
const { URL } = require("url");

const PORT = process.env.PORT || 8080;
const PREFIX = "/go?url=";

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a >= 224;
  }
  const l = ip.toLowerCase();
  return l === "::1" || l === "::" || l.startsWith("fc") || l.startsWith("fd") || l.startsWith("fe80") || l.startsWith("::ffff:");
}

async function assertPublic(u) {
  if (!/^https?:$/.test(u.protocol)) throw new Error("Only http/https allowed");
  const addrs = await dns.lookup(u.hostname, { all: true });
  if (addrs.some(a => isPrivateIp(a.address))) throw new Error("Private addresses blocked");
}


const crypto = require("crypto");
const SESSIONS = new Map();
const SID = "froxsid";

function getSession(req, res) {
  const m = /(?:^|;\s*)froxsid=([a-f0-9]{32})/.exec(req.headers.cookie || "");
  let id = m && m[1];
  if (!id || !SESSIONS.has(id)) {
    id = crypto.randomBytes(16).toString("hex");
    SESSIONS.set(id, []);
    const https = (req.headers["x-forwarded-proto"] || "").split(",")[0] === "https";
    const attrs = (process.env.EMBED === "1" && https) ? "SameSite=None; Secure; Partitioned" : (https ? "SameSite=Lax; Secure" : "SameSite=Lax");
    res.setHeader("set-cookie", `${SID}=${id}; Path=/; HttpOnly; ${attrs}`);
  }
  return SESSIONS.get(id);
}

function domainMatch(host, dom) { return host === dom || host.endsWith("." + dom); }
function pathMatch(path, cp) { return path === cp || path.startsWith(cp.endsWith("/") ? cp : cp + "/"); }

function storeCookies(jar, setCookies, url) {
  for (const line of setCookies) {
    const parts = line.split(";").map(x => x.trim());
    const eq = parts[0].indexOf("=");
    if (eq < 1) continue;
    const c = { name: parts[0].slice(0, eq), value: parts[0].slice(eq + 1),
      domain: url.hostname, hostOnly: true, path: "/", secure: false, expires: null };
    const dp = url.pathname.replace(/\/[^/]*$/, "") || "/";
    c.path = dp;
    for (const a of parts.slice(1)) {
      const [k, ...v] = a.split("="); const val = v.join("=");
      switch (k.toLowerCase()) {
        case "domain": { const d = val.replace(/^\./, "").toLowerCase();
          if (domainMatch(url.hostname, d)) { c.domain = d; c.hostOnly = false; } break; }
        case "path": if (val.startsWith("/")) c.path = val; break;
        case "secure": c.secure = true; break;
        case "max-age": c.expires = Date.now() + Number(val) * 1000; break;
        case "expires": if (c.expires === null) { const t = Date.parse(val); if (!isNaN(t)) c.expires = t; } break;
      }
    }
    const i = jar.findIndex(x => x.name === c.name && x.domain === c.domain && x.path === c.path);
    if (i >= 0) jar.splice(i, 1);
    if (c.expires !== null && c.expires <= Date.now()) continue;
    jar.push(c);
  }
}

function cookieHeader(jar, url) {
  const now = Date.now();
  return jar.filter(c => (c.expires === null || c.expires > now) &&
    (c.hostOnly ? url.hostname === c.domain : domainMatch(url.hostname, c.domain)) &&
    pathMatch(url.pathname, c.path) && (!c.secure || url.protocol === "https:"))
    .sort((a, b) => b.path.length - a.path.length)
    .map(c => `${c.name}=${c.value}`).join("; ");
}

const wrap = (abs) => PREFIX + encodeURIComponent(abs);
function resolve(val, base) {
  try {
    if (/^(javascript:|data:|mailto:|tel:|#|blob:)/i.test(val.trim())) return null;
    return wrap(new URL(val, base).href);
  } catch { return null; }
}

function rewriteHtml(html, base) {
  html = html.replace(/<base\b[^>]*>/gi, "");
  html = html.replace(/(\s(?:href|src|action|poster|data-src)\s*=\s*)(["'])(.*?)\2/gi,
    (m, pre, q, v) => { const r = resolve(v, base); return r ? pre + q + r + q : m; });
  html = html.replace(/(\ssrcset\s*=\s*)(["'])(.*?)\2/gi, (m, pre, q, v) => {
    const out = v.split(",").map(p => {
      const [u, ...rest] = p.trim().split(/\s+/);
      const r = resolve(u, base);
      return (r || u) + (rest.length ? " " + rest.join(" ") : "");
    }).join(", ");
    return pre + q + out + q;
  });
  html = html.replace(/<meta[^>]+http-equiv=["']?(content-security-policy|refresh)["']?[^>]*>/gi, "");
  return html;
}

function rewriteCss(css, base) {
  return css.replace(/url\(\s*(['"]?)(.*?)\1\s*\)/gi, (m, q, v) => {
    const r = resolve(v, base); return r ? `url(${q}${r}${q})` : m;
  });
}

const EMBED_JS = `(function(){var s=document.currentScript;var base=new URL(s.src).origin;
var t=s.getAttribute("data-target");var host=document.getElementById(s.getAttribute("data-mount")||"froxprox");
if(!host){host=document.createElement("div");s.parentNode.insertBefore(host,s);}
var f=document.createElement(["i","frame"].join(""));f.src=base+(t?"/go?url="+encodeURIComponent(t):"/");
f.style.cssText="width:100%;height:"+(s.getAttribute("data-height")||"600px")+";border:0";host.appendChild(f);})();`;

const HOME = `<!doctype html><html><head><meta charset="utf-8"><title>froxprox</title>
<style>body{font-family:sans-serif;max-width:560px;margin:15vh auto;text-align:center}
input{width:70%;padding:8px}button{padding:8px 14px}</style></head><body>
<h1>froxprox</h1><form action="/go" method="get">
<input name="url" placeholder="https://example.com" required><button>Go</button></form></body></html>`;

const server = http.createServer(async (req, res) => {
  const self = new URL(req.url, "http://localhost");
  if (self.pathname === "/") { res.writeHead(200, { "content-type": "text/html" }); return res.end(HOME); }
  if (self.pathname === "/embed.js") { res.writeHead(200, { "content-type": "text/javascript" }); return res.end(EMBED_JS); }
  if (self.pathname === "/health") { res.writeHead(200); return res.end("ok"); }
  if (self.pathname !== "/go") { res.writeHead(404); return res.end("Not found"); }

  const jar = getSession(req, res);
  let raw = self.searchParams.get("url");
  if (!raw) { res.writeHead(400); return res.end("Missing url"); }
  if (!/^https?:\/\//i.test(raw)) raw = "https://" + raw;

  try {
    const target = new URL(raw);
    await assertPublic(target);

    const headers = {};
    for (const h of ["accept", "accept-language", "content-type", "range"]) if (req.headers[h]) headers[h] = req.headers[h];
    const ck = cookieHeader(jar, target);
    if (ck) headers["cookie"] = ck;
    headers["referer"] = target.origin + "/";
    if (!["GET", "HEAD"].includes(req.method)) headers["origin"] = target.origin;
    headers["user-agent"] = req.headers["user-agent"] || "froxprox/1.0";

    let body;
    if (!["GET", "HEAD"].includes(req.method)) {
      const chunks = []; for await (const c of req) chunks.push(c); body = Buffer.concat(chunks);
    }
    const up = await fetch(target, { method: req.method, headers, body, redirect: "manual" });

    storeCookies(jar, up.headers.getSetCookie ? up.headers.getSetCookie() : [], target);
    const out = {};
    const ct = up.headers.get("content-type") || "";
    if (ct) out["content-type"] = ct;
    const loc = up.headers.get("location");
    if (loc) out["location"] = wrap(new URL(loc, target).href);

    if (/text\/html/i.test(ct)) {
      const html = rewriteHtml(await up.text(), target.href);
      res.writeHead(up.status, out); return res.end(html);
    }
    if (/text\/css/i.test(ct)) {
      const css = rewriteCss(await up.text(), target.href);
      res.writeHead(up.status, out); return res.end(css);
    }
    for (const h of ["content-length", "content-range", "accept-ranges", "cache-control"])
      if (up.headers.get(h)) out[h] = up.headers.get(h);
    res.writeHead(up.status, out);
    res.end(Buffer.from(await up.arrayBuffer()));
  } catch (e) {
    res.writeHead(502, { "content-type": "text/plain" });
    res.end("froxprox error: " + e.message);
  }
});

if (require.main === module) server.listen(PORT, "0.0.0.0", () => console.log(`froxprox on http://localhost:${PORT}`));
module.exports = { server, storeCookies, cookieHeader, rewriteHtml, rewriteCss, isPrivateIp };
