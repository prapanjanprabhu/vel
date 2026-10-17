import type { Channel } from "./types";

export interface ChannelFields {
  to: string;
  botToken: string;
  chatId: string;
  webhookUrl: string;
  url: string;
  secret: string;
}

export const emptyChannelFields: ChannelFields = { to: "", botToken: "", chatId: "", webhookUrl: "", url: "", secret: "" };

/** Builds the `config` object for a channel kind, or returns an error. Secrets are only ever sent, never stored client-side. */
export function buildChannelConfig(kind: Channel["kind"], f: ChannelFields): { config?: Record<string, string>; error?: string } {
  switch (kind) {
    case "email":
      return /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(f.to.trim()) ? { config: { to: f.to.trim() } } : { error: "Enter a valid email address." };
    case "telegram":
      return f.botToken.trim() && f.chatId.trim() ? { config: { bot_token: f.botToken.trim(), chat_id: f.chatId.trim() } } : { error: "Bot token and chat id are required." };
    case "slack":
      return f.webhookUrl.trim().startsWith("https://") ? { config: { webhook_url: f.webhookUrl.trim() } } : { error: "Slack webhook URLs start with https://." };
    case "webhook": {
      if (!f.url.trim().startsWith("https://") && !f.url.trim().startsWith("http://")) return { error: "Enter the receiving URL (https:// recommended)." };
      const config: Record<string, string> = { url: f.url.trim() };
      if (f.secret) {
        if (f.secret.length < 16 || f.secret.length > 200) return { error: "A signing secret must be 16 to 200 characters, or leave it empty to generate one." };
        config.secret = f.secret;
      }
      return { config };
    }
  }
}
