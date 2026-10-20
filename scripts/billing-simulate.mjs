// Plays a subscription through the real webhook endpoint of a development API, signed like Stripe signs it.
//   node scripts/billing-simulate.mjs <tenant-uuid> <created|updated|payment_failed|deleted> [plan]
// Uses VEL_STRIPE_WEBHOOK_SECRETS (first secret), VEL_STRIPE_PRICES and VEL_API_URL from the environment.
import { createHmac, randomBytes } from "node:crypto";

const [tenant, action, plan = "team"] = process.argv.slice(2);
const secret = (process.env.VEL_STRIPE_WEBHOOK_SECRETS ?? "whsec_dev_0123456789abcdef").split(",")[0].trim();
const prices = Object.fromEntries((process.env.VEL_STRIPE_PRICES ?? "team=price_team,scale=price_scale").split(",").map((p) => p.split("=")));
const api = process.env.VEL_API_URL ?? "http://127.0.0.1:8080";
if (!tenant || !["created", "updated", "payment_failed", "deleted"].includes(action)) {
  console.error("usage: node scripts/billing-simulate.mjs <tenant-uuid> <created|updated|payment_failed|deleted> [plan]");
  process.exit(2);
}

const now = Math.floor(Date.now() / 1000);
const sub = (status) => ({
  id: "sub_dev_" + tenant.slice(0, 8), customer: "cus_dev_" + tenant.slice(0, 8), status, cancel_at_period_end: false,
  current_period_end: now + 30 * 86400, metadata: { tenant_id: tenant }, items: { data: [{ price: { id: prices[plan] } }] },
});
const objects = {
  created: ["customer.subscription.created", sub("active")],
  updated: ["customer.subscription.updated", sub("active")],
  deleted: ["customer.subscription.deleted", sub("canceled")],
  payment_failed: ["invoice.payment_failed", { id: "in_dev_1", customer: "cus_dev_" + tenant.slice(0, 8), subscription: "sub_dev_" + tenant.slice(0, 8) }],
};
const [type, object] = objects[action];
const body = JSON.stringify({ id: "evt_dev_" + randomBytes(6).toString("hex"), type, created: now, data: { object } });
const sig = createHmac("sha256", secret).update(`${now}.${body}`).digest("hex");
const res = await fetch(api + "/v1/billing/webhook/stripe", { method: "POST", headers: { "Content-Type": "application/json", "Stripe-Signature": `t=${now},v1=${sig}` }, body });
console.log(res.status, await res.text());
