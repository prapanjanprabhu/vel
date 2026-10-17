import { describe, expect, it } from "vitest";
import { assertionToJSON, attestationToJSON, b64urlToBuffer, bufferToB64url, toCreationOptions, toRequestOptions } from "./webauthn";

const bytes = (b: ArrayBuffer) => Array.from(new Uint8Array(b));

describe("base64url", () => {
  it("round-trips arbitrary bytes without padding or unsafe characters", () => {
    for (const arr of [[], [0], [255, 254, 253], [251, 255, 191], Array.from({ length: 100 }, (_, i) => (i * 37) % 256)]) {
      const enc = bufferToB64url(new Uint8Array(arr).buffer);
      expect(enc).toMatch(/^[A-Za-z0-9_-]*$/);
      expect(bytes(b64urlToBuffer(enc))).toEqual(arr);
    }
  });
});

describe("option conversion", () => {
  it("decodes challenge, user id and credential ids for registration", () => {
    const o = toCreationOptions({
      publicKey: {
        challenge: "AQID",
        rp: { name: "Vel", id: "localhost" },
        user: { id: "BAUG", name: "a@example.test", displayName: "a" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        excludeCredentials: [{ id: "BwgJ", type: "public-key" }],
      },
    });
    expect(bytes(o.challenge as ArrayBuffer)).toEqual([1, 2, 3]);
    expect(bytes(o.user.id as ArrayBuffer)).toEqual([4, 5, 6]);
    expect(bytes(o.excludeCredentials?.[0]?.id as ArrayBuffer)).toEqual([7, 8, 9]);
  });

  it("decodes challenge for discoverable login (no allowed credentials)", () => {
    const o = toRequestOptions({ publicKey: { challenge: "AQID", rpId: "localhost", userVerification: "required" } });
    expect(bytes(o.challenge as ArrayBuffer)).toEqual([1, 2, 3]);
    expect(o.allowCredentials).toBeUndefined();
    expect(o.userVerification).toBe("required");
  });
});

describe("credential serialisation", () => {
  const fakeCred = (response: object) => ({ id: "cred", rawId: new Uint8Array([1, 2]).buffer, type: "public-key", authenticatorAttachment: null, response }) as unknown as PublicKeyCredential;

  it("serialises an assertion the way go-webauthn parses it", () => {
    const j = assertionToJSON(fakeCred({ authenticatorData: new Uint8Array([1]).buffer, clientDataJSON: new Uint8Array([2]).buffer, signature: new Uint8Array([3]).buffer, userHandle: new Uint8Array([4]).buffer }));
    expect(j).toMatchObject({ id: "cred", rawId: "AQI", type: "public-key", response: { authenticatorData: "AQ", clientDataJSON: "Ag", signature: "Aw", userHandle: "BA" } });
  });

  it("omits a missing userHandle and lists transports for an attestation", () => {
    const a = assertionToJSON(fakeCred({ authenticatorData: new ArrayBuffer(1), clientDataJSON: new ArrayBuffer(1), signature: new ArrayBuffer(1), userHandle: null })) as { response: Record<string, unknown> };
    expect(a.response.userHandle).toBeUndefined();
    const r = attestationToJSON(fakeCred({ attestationObject: new Uint8Array([9]).buffer, clientDataJSON: new Uint8Array([8]).buffer, getTransports: () => ["internal"] }));
    expect(r).toMatchObject({ response: { attestationObject: "CQ", transports: ["internal"] } });
  });
});
