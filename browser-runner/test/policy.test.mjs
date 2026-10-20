import assert from "node:assert/strict";
import { test } from "node:test";
import { ipBlocked, makePolicy, pinnedHostRules, resolveSafe } from "../src/policy.mjs";

test("internal, metadata, loopback, link-local and special addresses are blocked", () => {
  for (const ip of ["127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255",
    "::1", "::", "fe80::1", "fc00::1", "fd12::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::7f00:1", "2001:db8::1", "not-an-ip", ""]) {
    assert.ok(ipBlocked(ip), `${ip} should be blocked`);
  }
  for (const ip of ["93.184.216.34", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "172.32.0.1", "11.0.0.1"]) assert.ok(!ipBlocked(ip), `${ip} should be allowed`);
});

test("resolveSafe pins a public address and refuses mixed or internal answers", async () => {
  assert.equal(await resolveSafe("shop.example.org", async () => [{ address: "93.184.216.34", family: 4 }]), "93.184.216.34");
  assert.equal(await resolveSafe("shop.example.org", async () => [{ address: "2606:4700::1", family: 6 }, { address: "93.184.216.34", family: 4 }]), "93.184.216.34");
  await assert.rejects(resolveSafe("evil.example.org", async () => [{ address: "93.184.216.34", family: 4 }, { address: "10.0.0.5", family: 4 }]), /disallowed/);
  await assert.rejects(resolveSafe("evil.example.org", async () => [{ address: "169.254.169.254", family: 4 }]), /disallowed/);
  await assert.rejects(resolveSafe("evil.example.org", async () => []), /did not resolve/);
  await assert.rejects(resolveSafe("127.0.0.1"), /not an IP/);
});

test("the browser can resolve only the pinned host", () => {
  assert.equal(pinnedHostRules("shop.example.org", "93.184.216.34"), "--host-resolver-rules=MAP shop.example.org 93.184.216.34, MAP * ~NOTFOUND");
  assert.ok(pinnedHostRules("a.example.org", "2606:4700::1").includes("MAP a.example.org [2606:4700::1], MAP * ~NOTFOUND"));
});

test("the request policy allows only https on the verified host", () => {
  const p = makePolicy("Shop.Example.org.");
  for (const ok of ["https://shop.example.org/", "https://shop.example.org:443/x?y=1", "https://SHOP.example.org./", "data:text/plain,hi", "about:blank"]) assert.ok(p.check(ok).ok, ok);
  for (const no of ["http://shop.example.org/", "https://evil.example/", "https://cdn.shop.example.org/", "https://shop.example.org.evil.test/", "https://shop.example.org:8443/",
    "https://user:pw@shop.example.org/", "https://169.254.169.254/latest", "https://127.0.0.1/", "https://[::1]/", "https://2130706433/", "ftp://shop.example.org/", "file:///etc/passwd", "javascript:alert(1)", "ws://shop.example.org/", "not a url", ""]) {
    assert.ok(!p.check(no).ok, `${no} should be refused`);
  }
});

test("IPv4 hidden inside IPv6 is judged as IPv4", () => {
  for (const ip of ["::ffff:127.0.0.1", "::ffff:7f00:1", "0:0:0:0:0:ffff:a00:1", "::ffff:169.254.169.254", "::127.0.0.1", "::ffff:192.168.0.1"]) assert.ok(ipBlocked(ip), ip);
  for (const ip of ["::ffff:8.8.8.8", "::ffff:808:808"]) assert.ok(!ipBlocked(ip), ip);
});
