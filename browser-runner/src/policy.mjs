import { BlockList, isIP } from "node:net";
import { lookup } from "node:dns/promises";
import { embeddedV4 } from "./ip6.mjs";

// Address ranges a browser check must never reach. This is the second line of defence: the container's network
// policy denies the same ranges at the firewall (deploy/browser-runner), and the browser is pinned to one
// validated address (see pinnedHostRules).
const blocked = new BlockList();
for (const [net, prefix] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24],
  ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 3],
]) blocked.addSubnet(net, prefix, "ipv4");
for (const [net, prefix] of [
  ["::", 128], ["::1", 128], ["64:ff9b::", 96], ["64:ff9b:1::", 48], ["100::", 64], ["2001::", 32], ["2001:db8::", 32], ["2002::", 16],
  ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8],
]) blocked.addSubnet(net, prefix, "ipv6");

/** True when ip (v4 or v6 text) must not be contacted. Anything unparseable is blocked. */
export function ipBlocked(ip) {
  const v = isIP(ip);
  if (v === 0) return true;
  if (v === 6) {
    // IPv4-mapped (::ffff:a.b.c.d or ::ffff:7f00:1) and IPv4-compatible forms are judged by the IPv4 address inside.
    const inner = embeddedV4(ip);
    if (inner) return ipBlocked(inner);
  }
  return blocked.check(ip, v === 4 ? "ipv4" : "ipv6");
}

/**
 * Resolves host and returns one address that is safe to pin, or throws. Every answer must be allowed: a name that
 * resolves to a mix of public and internal addresses is refused as a whole (DNS rebinding and split-horizon tricks).
 */
export async function resolveSafe(host, lookupFn = (h) => lookup(h, { all: true, verbatim: true })) {
  if (isIP(host)) throw new Error("the check host must be a name, not an IP address");
  const answers = await lookupFn(host);
  if (!answers.length) throw new Error("the host did not resolve");
  for (const a of answers) if (ipBlocked(a.address)) throw new Error("the host resolves to a disallowed address");
  const v4 = answers.find((a) => a.family === 4);
  return (v4 ?? answers[0]).address;
}

/** Chromium argument that lets the browser resolve exactly one name, mapped to the validated address. */
export function pinnedHostRules(host, ip) {
  const target = isIP(ip) === 6 ? `[${ip}]` : ip;
  // Rules apply in order and the first match wins, so the pin must come before the catch-all.
  return `--host-resolver-rules=MAP ${host} ${target}, MAP * ~NOTFOUND`;
}

/**
 * Decides whether a browser request may be sent. Production use is strict: https only, port 443, no credentials, no
 * IP literals, and exactly the verified host. `allow` exists for tests of the executor only and is not reachable
 * from configuration.
 */
export function makePolicy(host, allow) {
  const site = host.toLowerCase().replace(/\.$/, "");
  return {
    site,
    check(rawUrl) {
      if (allow) return allow(rawUrl);
      let u;
      try {
        u = new URL(rawUrl);
      } catch {
        return { ok: false, reason: "unparseable URL" };
      }
      if (u.protocol === "data:" || u.protocol === "blob:" || u.protocol === "about:") return { ok: true }; // no network
      if (u.protocol !== "https:") return { ok: false, reason: `scheme ${u.protocol} is not allowed` };
      if (u.username || u.password) return { ok: false, reason: "credentials in URL" };
      if (u.port && u.port !== "443") return { ok: false, reason: "port is not allowed" };
      const h = u.hostname.toLowerCase().replace(/\.$/, "");
      if (isIP(h) || h.startsWith("[")) return { ok: false, reason: "IP literal" };
      if (h !== site) return { ok: false, reason: "host is not the verified host" };
      return { ok: true };
    },
  };
}
