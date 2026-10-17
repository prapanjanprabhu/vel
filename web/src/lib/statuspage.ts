import type { StatusComponent } from "./types";

const SLUG = /^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$/;

export interface ComponentDraft {
  monitor_id: string;
  display_name: string;
}

/** Validates a page before sending; the server re-validates everything. */
export function validatePage(slug: string | null, title: string, comps: ComponentDraft[]): string | null {
  if (slug !== null) {
    if (!SLUG.test(slug) || slug.includes("--")) return "The address must be 3-40 characters: lower-case letters, digits and single hyphens.";
  }
  if (!title.trim()) return "Give the page a title.";
  if (comps.length > 50) return "A page can show at most 50 components.";
  const seen = new Set<string>();
  for (const [i, c] of comps.entries()) {
    if (!c.monitor_id) return `Component ${i + 1}: choose a monitor.`;
    if (!c.display_name.trim()) return `Component ${i + 1}: give it a public name.`;
    if (seen.has(c.monitor_id)) return `Component ${i + 1}: that monitor is already listed.`;
    seen.add(c.monitor_id);
  }
  return null;
}

export function toDrafts(comps: StatusComponent[]): ComponentDraft[] {
  return [...comps].sort((a, b) => a.position - b.position).map((c) => ({ monitor_id: c.monitor_id, display_name: c.display_name }));
}
