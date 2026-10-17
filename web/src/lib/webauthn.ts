// WebAuthn helpers. The server (go-webauthn) sends and expects base64url strings for every binary field; the
// browser API wants ArrayBuffers. These converters are the only place that difference lives.

export function b64urlToBuffer(s: string): ArrayBuffer {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

export function bufferToB64url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

interface CredDescriptorJSON {
  id: string;
  type: PublicKeyCredentialType;
  transports?: AuthenticatorTransport[];
}

interface CreationOptionsJSON {
  publicKey: Omit<PublicKeyCredentialCreationOptions, "challenge" | "user" | "excludeCredentials"> & {
    challenge: string;
    user: { id: string; name: string; displayName: string };
    excludeCredentials?: CredDescriptorJSON[];
  };
}

interface RequestOptionsJSON {
  publicKey: Omit<PublicKeyCredentialRequestOptions, "challenge" | "allowCredentials"> & {
    challenge: string;
    allowCredentials?: CredDescriptorJSON[];
  };
}

function descriptors(list?: CredDescriptorJSON[]): PublicKeyCredentialDescriptor[] | undefined {
  return list?.map((c) => ({ ...c, id: b64urlToBuffer(c.id) }));
}

export function passkeysSupported(): boolean {
  return typeof window !== "undefined" && typeof window.PublicKeyCredential !== "undefined" && !!navigator.credentials;
}

export function toCreationOptions(o: CreationOptionsJSON): PublicKeyCredentialCreationOptions {
  const p = o.publicKey;
  return {
    ...p,
    challenge: b64urlToBuffer(p.challenge),
    user: { ...p.user, id: b64urlToBuffer(p.user.id) },
    excludeCredentials: descriptors(p.excludeCredentials),
  };
}

export function toRequestOptions(o: RequestOptionsJSON): PublicKeyCredentialRequestOptions {
  const p = o.publicKey;
  return { ...p, challenge: b64urlToBuffer(p.challenge), allowCredentials: descriptors(p.allowCredentials) };
}

/** The JSON body go-webauthn parses after registration. */
export function attestationToJSON(c: PublicKeyCredential): unknown {
  const r = c.response as AuthenticatorAttestationResponse;
  return {
    id: c.id,
    rawId: bufferToB64url(c.rawId),
    type: c.type,
    authenticatorAttachment: c.authenticatorAttachment ?? undefined,
    response: {
      attestationObject: bufferToB64url(r.attestationObject),
      clientDataJSON: bufferToB64url(r.clientDataJSON),
      transports: typeof r.getTransports === "function" ? r.getTransports() : [],
    },
  };
}

/** The JSON body go-webauthn parses after authentication. */
export function assertionToJSON(c: PublicKeyCredential): unknown {
  const r = c.response as AuthenticatorAssertionResponse;
  return {
    id: c.id,
    rawId: bufferToB64url(c.rawId),
    type: c.type,
    authenticatorAttachment: c.authenticatorAttachment ?? undefined,
    response: {
      authenticatorData: bufferToB64url(r.authenticatorData),
      clientDataJSON: bufferToB64url(r.clientDataJSON),
      signature: bufferToB64url(r.signature),
      userHandle: r.userHandle ? bufferToB64url(r.userHandle) : undefined,
    },
  };
}

export async function createPasskey(options: CreationOptionsJSON): Promise<unknown> {
  const cred = (await navigator.credentials.create({ publicKey: toCreationOptions(options) })) as PublicKeyCredential | null;
  if (!cred) throw new Error("No passkey was created.");
  return attestationToJSON(cred);
}

export async function getPasskeyAssertion(options: RequestOptionsJSON): Promise<unknown> {
  const cred = (await navigator.credentials.get({ publicKey: toRequestOptions(options) })) as PublicKeyCredential | null;
  if (!cred) throw new Error("No passkey was selected.");
  return assertionToJSON(cred);
}

/** Cancelling the browser prompt is not an error worth shouting about. */
export function isCancelled(e: unknown): boolean {
  return e instanceof DOMException && (e.name === "NotAllowedError" || e.name === "AbortError");
}
