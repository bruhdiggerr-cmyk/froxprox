const test = require("node:test");
const assert = require("node:assert");
const { storeCookies, cookieHeader, server, rewriteHtml, rewriteCss, isPrivateIp } = require("../server.js");

test("rewrites links and sources", () => {
  const out = rewriteHtml('<a href="/a">x</a><img src="https://cdn.x.com/i.png">', "https://example.com/");
  assert.ok(out.includes("/go?url=" + encodeURIComponent("https://example.com/a")));
  assert.ok(out.includes(encodeURIComponent("https://cdn.x.com/i.png")));
});

test("leaves javascript: and anchors alone", () => {
  const out = rewriteHtml('<a href="#top">x</a><a href="javascript:void(0)">y</a>', "https://example.com/");
  assert.ok(out.includes('href="#top"') && out.includes("javascript:void(0)"));
});

test("rewrites css url()", () => {
  assert.ok(rewriteCss("a{background:url(/b.png)}", "https://e.com/").includes("/go?url="));
});

test("blocks private IPs", () => {
  for (const ip of ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1"]) assert.ok(isPrivateIp(ip));
  assert.ok(!isPrivateIp("8.8.8.8"));
});

test("server: home, health, and SSRF block", async () => {
  await new Promise(r => server.listen(0, r));
  const base = "http://localhost:" + server.address().port;
  assert.strictEqual((await fetch(base + "/health")).status, 200);
  const home = await (await fetch(base + "/")).text();
  assert.ok(home.includes("froxprox") && !/<iframe/i.test(home));
  const bad = await fetch(base + "/go?url=" + encodeURIComponent("http://127.0.0.1/"));
  assert.strictEqual(bad.status, 502);
  server.close();
});

test("cookie jar stores and sends matching cookies", () => {
  const jar = [];
  const u = new URL("https://app.example.com/login/form");
  storeCookies(jar, ["sid=abc; Path=/; Secure; HttpOnly", "pref=1; Domain=example.com; Path=/", "gone=1; Max-Age=0"], u);
  assert.strictEqual(jar.length, 2);
  assert.ok(cookieHeader(jar, new URL("https://app.example.com/x")).includes("sid=abc"));
  assert.ok(cookieHeader(jar, new URL("https://other.example.com/")) === "pref=1");
  assert.ok(!cookieHeader(jar, new URL("http://app.example.com/")).includes("sid"));
  assert.strictEqual(cookieHeader(jar, new URL("https://evil.com/")), "");
});

test("session cookie issued to browser, never upstream cookies", async () => {
  await new Promise(r => server.listen(0, r));
  const r = await fetch("http://localhost:" + server.address().port + "/go?url=" + encodeURIComponent("http://127.0.0.1/"));
  assert.ok((r.headers.get("set-cookie") || "").includes("froxsid="));
  server.close();
});
