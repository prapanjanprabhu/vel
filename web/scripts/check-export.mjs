// Fails the build if the static export contains anything the production CSP (script-src 'self'; style-src 'self')
// would block or that would weaken it: inline scripts, event-handler attributes, style attributes, javascript: URLs,
// or resources loaded from other origins.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const DATA_SCRIPT_TYPES = new Set(["application/json", "application/ld+json"]);

/** @param {string} html @returns {string[]} */
export function checkHtml(html) {
  const problems = [];
  const tags = html.match(/<[a-zA-Z][^>]*>/g) ?? [];
  for (const tag of tags) {
    const name = /^<([a-zA-Z0-9-]+)/.exec(tag)?.[1]?.toLowerCase() ?? "";
    if (/\son[a-z]+\s*=/i.test(tag)) problems.push(`event handler attribute in ${tag.slice(0, 80)}`);
    if (/\sstyle\s*=/i.test(tag)) problems.push(`style attribute in ${tag.slice(0, 80)}`);
    if (/\s(?:href|src|action|formaction)\s*=\s*["']?\s*(?:javascript|data:text\/html)/i.test(tag)) problems.push(`script URL in ${tag.slice(0, 80)}`);
    if (name === "script") {
      const type = /\stype\s*=\s*["']?([^"'\s>]+)/i.exec(tag)?.[1]?.toLowerCase();
      const src = /\ssrc\s*=\s*["']?([^"'\s>]+)/i.exec(tag)?.[1];
      if (!src && !(type && DATA_SCRIPT_TYPES.has(type))) problems.push("inline script");
    }
    if (name === "script" || name === "link" || name === "img" || name === "iframe") {
      const url = /\s(?:src|href)\s*=\s*["']?([^"'\s>]+)/i.exec(tag)?.[1];
      if (url && /^(?:https?:)?\/\//i.test(url)) problems.push(`cross-origin resource ${url}`);
    }
  }
  if (/<style[\s>]/i.test(html)) problems.push("inline <style> element");
  return problems;
}

function walk(dir) {
  return readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

export function checkDir(dir) {
  const files = walk(dir).filter((f) => f.endsWith(".html"));
  const failures = [];
  for (const f of files) for (const p of checkHtml(readFileSync(f, "utf8"))) failures.push(`${f}: ${p}`);
  return { files: files.length, failures };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const dir = resolve(process.argv[2] ?? "out");
  const { files, failures } = checkDir(dir);
  if (files === 0) {
    console.error(`check-export: no HTML found in ${dir}; run "npm run build" first`);
    process.exit(1);
  }
  if (failures.length > 0) {
    console.error(`check-export: ${failures.length} CSP violation(s):`);
    for (const f of failures) console.error(`  ${f}`);
    process.exit(1);
  }
  console.log(`check-export: ${files} pages are CSP-clean`);
}
