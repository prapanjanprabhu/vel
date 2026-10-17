import type { EscalationStep } from "./types";

/** Validates an escalation policy before it is sent. The server enforces the same rules. */
export function validatePolicy(name: string, steps: EscalationStep[]): string | null {
  if (!name.trim()) return "Give the policy a name.";
  if (steps.length === 0) return "Add at least one step.";
  if (steps.length > 10) return "A policy can have at most 10 steps.";
  for (const [i, s] of steps.entries()) {
    if (!s.target_id) return `Step ${i + 1}: choose who to notify.`;
    if (!Number.isInteger(s.wait_minutes) || s.wait_minutes < 0 || s.wait_minutes > 1440) return `Step ${i + 1}: wait must be 0 to 1440 minutes.`;
  }
  return null;
}
