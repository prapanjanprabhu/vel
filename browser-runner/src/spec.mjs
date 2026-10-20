// Validation of a check definition. This mirrors pkg/synthetic (Go); both are tested against
// pkg/synthetic/testdata/spec_cases.json. The runner validates again even though the API already did: a
// compromised or buggy API must not be able to make the runner do something a step cannot express.

export const LIMITS = { maxSteps: 20, maxSelector: 200, maxText: 200, maxValue: 500, maxPath: 200, maxWaitMs: 5000, maxSpecBytes: 32 << 10 };
export const KEYS = new Set(["Enter", "Tab", "Escape", "ArrowDown", "ArrowUp", "Space"]);

const FIELDS = { goto: ["path"], click: ["selector"], expect_visible: ["selector"], fill: ["selector", "value"], press: ["key"], expect_text: ["text"], expect_url: ["contains"], wait_ms: ["ms"] };
const ALL_FIELDS = ["action", "path", "selector", "value", "key", "text", "contains", "ms"];
const VAR = /^\{\{([A-Z][A-Z0-9_]{0,63})\}\}$/;
const PATH = /^\/[A-Za-z0-9\-._~/%?&=+,:@!$'()*;]*$/;

const hasControl = (s) => /[\u0000-\u001f\u007f-\u009f]/.test(s);
const text = (s, max) => typeof s === "string" && s.length > 0 && s.length <= max && !hasControl(s);

export function validPath(p) {
  if (typeof p !== "string" || p.length < 1 || p.length > LIMITS.maxPath || p.includes("//") || !PATH.test(p)) return false;
  const path = p.split("?")[0];
  for (const seg of path.split("/")) {
    if (seg === ".." || seg === ".") return false;
    const l = seg.toLowerCase();
    if (l.includes("%2e") || l.includes("%2f") || l.includes("%5c")) return false;
  }
  return true;
}

export function validSelector(s) {
  if (!text(s, LIMITS.maxSelector)) return false;
  const l = s.trim().toLowerCase();
  return !(l.includes(">>") || l.startsWith("xpath") || l.startsWith("//") || l.startsWith("..") || l.startsWith("js=") || l.startsWith("internal:") || l.startsWith("role=") || l.startsWith("id=") || l.startsWith("data-testid") || l.includes("javascript:"));
}

/** Returns an error message, or null when the definition is acceptable. */
export function validate(spec) {
  if (spec === null || typeof spec !== "object" || Array.isArray(spec)) return "definition must be an object";
  if (Object.keys(spec).some((k) => k !== "steps")) return "unknown top-level field";
  const steps = spec.steps;
  if (!Array.isArray(steps) || steps.length === 0) return "add at least one step";
  if (steps.length > LIMITS.maxSteps) return `at most ${LIMITS.maxSteps} steps`;
  if (steps[0]?.action !== "goto") return "the first step must be goto";
  for (const [i, st] of steps.entries()) {
    const at = `step ${i + 1}`;
    if (st === null || typeof st !== "object" || Array.isArray(st)) return `${at}: not an object`;
    const allowed = FIELDS[st.action];
    if (!allowed) return `${at}: unknown action`;
    for (const k of Object.keys(st)) {
      if (k !== "action" && !allowed.includes(k)) return `${at}: ${st.action} does not take ${k}`;
      if (!ALL_FIELDS.includes(k)) return `${at}: unknown field`;
    }
    switch (st.action) {
      case "goto":
        if (!validPath(st.path)) return `${at}: goto needs a path`;
        break;
      case "click":
      case "expect_visible":
        if (!validSelector(st.selector)) return `${at}: bad selector`;
        break;
      case "fill":
        if (!validSelector(st.selector)) return `${at}: bad selector`;
        if (!text(st.value, LIMITS.maxValue)) return `${at}: fill needs a value`;
        if (st.value.includes("{{") && !VAR.test(st.value)) return `${at}: a variable must be the whole value`;
        break;
      case "press":
        if (!KEYS.has(st.key)) return `${at}: unsupported key`;
        break;
      case "expect_text":
        if (!text(st.text, LIMITS.maxText)) return `${at}: bad text`;
        break;
      case "expect_url":
        if (!text(st.contains, LIMITS.maxText)) return `${at}: bad fragment`;
        break;
      case "wait_ms":
        if (!Number.isInteger(st.ms) || st.ms < 1 || st.ms > LIMITS.maxWaitMs) return `${at}: bad wait`;
        break;
    }
  }
  return null;
}

/** Parses JSON text and validates it. */
export function parse(textOrValue) {
  let spec = textOrValue;
  if (typeof textOrValue === "string") {
    if (textOrValue.length === 0 || textOrValue.length > LIMITS.maxSpecBytes) return { error: "bad size" };
    try {
      spec = JSON.parse(textOrValue);
    } catch {
      return { error: "not JSON" };
    }
  }
  const error = validate(spec);
  return error ? { error } : { spec };
}

export function variableOf(value) {
  return VAR.exec(value)?.[1] ?? null;
}
