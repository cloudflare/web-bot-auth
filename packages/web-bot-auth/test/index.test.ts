import { appendSignature, createSignature, component } from "http-message-sig";
import { parseDictionary, serializeDictionary } from "structured-headers";
import { describe, expect, it, vi } from "vitest";
import {
  generateNonce,
  listSignatures,
  sign,
  signSync,
  validateNonce,
  verify,
  type SignatureFields,
  type WebBotSigner,
  type WebBotSignerSync,
  type WebBotVerifier,
} from "../src/index";
import { signerFromJWK, verifierFromJWK } from "../src/crypto";
import mldsa44Jwk from "../../../examples/rfc9421-keys/mldsa44.json";
import vectors1 from "./test_data/web_bot_auth_architecture_v1.json";
import vectors2 from "./test_data/web_bot_auth_architecture_v2.json";
import dualVectors from "./test_data/web_bot_auth_dual_signature_v1.json";

const vectors = [...vectors1, ...vectors2];

const created = new Date("2025-01-01T00:00:00Z");
const expires = new Date("2025-01-01T01:00:00Z");
const now = new Date("2025-01-01T00:30:00Z");
const base64Nonce =
  "yT+sZR1glKOTemVLbmPDFwPScbB1Zj/sMNPEFZcjwJW5jK/taa7HviOXovVwiZOfrrLHS2SbLFUQBxPYZChf7g==";
const base64UrlNonce = base64Nonce
  .replace(/\+/g, "-")
  .replace(/\//g, "_")
  .replace(/=+$/, "");
const ed25519Vector = vectors.find((vector) => vector.key.kty === "OKP");
if (ed25519Vector === undefined) throw new Error("missing Ed25519 vector");
const ed25519Jwk: JsonWebKey = ed25519Vector.key;

function withSignature(request: Request, fields: SignatureFields): Request {
  const headers = new Headers(request.headers);
  headers.set("signature", fields.signature);
  headers.set("signature-input", fields.signatureInput);
  return new Request(request, { headers });
}

async function signedRequest(
  request: Request,
  signer: WebBotSigner,
  overrides: Partial<{
    readonly created: Date;
    readonly expires: Date;
    readonly nonce: string;
    readonly label: string;
  }> = {}
): Promise<Request> {
  return withSignature(
    request,
    await sign(request, {
      signer,
      created: overrides.created ?? created,
      expires: overrides.expires ?? expires,
      nonce: overrides.nonce,
      label: overrides.label,
    })
  );
}

describe.each(vectors)("architecture vector: $label/$key.kty", (vector) => {
  it("signs and verifies", async () => {
    const signer = await signerFromJWK(vector.key);
    const headers = new Headers();
    if (vector.signature_agent !== undefined) {
      headers.set("signature-agent", vector.signature_agent);
    }
    const signatureAgentKey =
      "signature_agent_key" in vector &&
      typeof vector.signature_agent_key === "string"
        ? vector.signature_agent_key
        : undefined;
    const request = new Request(vector.target_url, { headers });
    const fields = await sign(request, {
      signer,
      created: new Date(vector.created_ms),
      expires: new Date(vector.expires_ms),
      nonce: vector.nonce,
      label: vector.label,
      signatureAgentKey,
    });
    expect(fields.signatureInput).toBe(vector.signature_input);

    const verifier = await verifierFromJWK(
      vector.key.kty === "AKP" ? vector.key : { ...vector.key, alg: undefined }
    );
    const result = await verify(withSignature(request, fields), {
      now: new Date(vector.created_ms),
      resolver: () => verifier,
    });
    expect(result.keyid).toBe(signer.keyid);
    if (signatureAgentKey !== undefined) {
      expect(result.signatureAgent?.label).toBe(signatureAgentKey);
    }

    const vectorFields: SignatureFields = {
      signature: vector.signature,
      signatureInput: vector.signature_input,
    };
    await expect(
      verify(withSignature(request, vectorFields), {
        now: new Date(vector.created_ms),
        resolver: () => verifier,
      })
    ).resolves.toMatchObject({ keyid: signer.keyid });
  });
});

describe.each(dualVectors)("dual signature vector: $name", (vector) => {
  it("verifies both signatures and defaults to ML-DSA-44", async () => {
    const verifiers = new Map(
      await Promise.all(
        vector.signatures.map(async (entry) => {
          const v = await verifierFromJWK(entry.key);
          return [v.keyid, v] as const;
        })
      )
    );
    const headers = new Headers({
      signature: vector.signature,
      "signature-input": vector.signature_input,
      ...("signature_agent" in vector && vector.signature_agent
        ? { "signature-agent": vector.signature_agent }
        : {}),
    });
    const request = new Request(vector.target_url, { headers });
    const resolver = ({ keyid }: { readonly keyid: string }) => {
      const v = verifiers.get(keyid);
      if (v === undefined) throw new Error(`unknown key ${keyid}`);
      return v;
    };
    const now = new Date(vector.created_ms);

    await expect(verify(request, { now, resolver })).resolves.toMatchObject({
      label: "sig2",
      algorithm: "ml-dsa-44",
    });
    for (const entry of vector.signatures) {
      await expect(
        verify(request, { label: entry.label, now, resolver })
      ).resolves.toMatchObject({ label: entry.label });
    }
  });
});

describe.each(dualVectors)(
  "dual signature vector, partial key knowledge: $name",
  (vector) => {
    const now = new Date(vector.created_ms);

    function dualRequest(signature = vector.signature): Request {
      const headers = new Headers({
        signature,
        "signature-input": vector.signature_input,
        ...("signature_agent" in vector && vector.signature_agent
          ? { "signature-agent": vector.signature_agent }
          : {}),
      });
      return new Request(vector.target_url, { headers });
    }

    async function resolverFor(kty: string) {
      const entry = vector.signatures.find((s) => s.key.kty === kty);
      if (entry === undefined) throw new Error(`missing ${kty} key`);
      const known = await verifierFromJWK(entry.key);
      return {
        label: entry.label,
        resolver: ({ keyid }: { readonly keyid: string }) =>
          keyid === known.keyid ? known : undefined,
      };
    }

    it("falls back to Ed25519 when the resolver does not know the ML-DSA-44 key", async () => {
      const { label, resolver } = await resolverFor("OKP");
      await expect(
        verify(dualRequest(), { now, resolver })
      ).resolves.toMatchObject({ label, algorithm: "ed25519" });
    });

    it("still prefers ML-DSA-44 when the resolver knows only that key", async () => {
      const { label, resolver } = await resolverFor("AKP");
      await expect(
        verify(dualRequest(), { now, resolver })
      ).resolves.toMatchObject({ label, algorithm: "ml-dsa-44" });
    });

    it("does not fall back when a resolved ML-DSA-44 signature is invalid", async () => {
      const verifiers = new Map(
        await Promise.all(
          vector.signatures.map(async (entry) => {
            const v = await verifierFromJWK(entry.key);
            return [v.keyid, v] as const;
          })
        )
      );
      const pq = vector.signatures.find((s) => s.key.kty === "AKP");
      if (pq === undefined) throw new Error("missing ML-DSA-44 entry");
      const marker = `${pq.label}=:`;
      const at = vector.signature.indexOf(marker) + marker.length + 10;
      const flipped = vector.signature[at] === "A" ? "B" : "A";
      const tampered =
        vector.signature.slice(0, at) +
        flipped +
        vector.signature.slice(at + 1);
      await expect(
        verify(dualRequest(tampered), {
          now,
          resolver: ({ keyid }) => verifiers.get(keyid),
        })
      ).rejects.toMatchObject({ code: "VerificationFailed" });
    });

    it("rejects when the resolver knows neither key", async () => {
      await expect(
        verify(dualRequest(), { now, resolver: () => undefined })
      ).rejects.toMatchObject({ code: "ResolverFailed" });
    });

    it("does not fall back when the resolver throws", async () => {
      const { resolver } = await resolverFor("OKP");
      const calls: string[] = [];
      await expect(
        verify(dualRequest(), {
          now,
          resolver: (candidate) => {
            calls.push(candidate.keyid);
            if (candidate.algorithm === "ml-dsa-44") {
              throw new Error("directory fetch failed");
            }
            return resolver(candidate);
          },
        })
      ).rejects.toMatchObject({ code: "ResolverFailed" });
      expect(calls).toHaveLength(1);
    });

    it("requires a label when fallback reaches two signatures of one algorithm", async () => {
      const ed = vector.signatures.find((s) => s.key.kty === "OKP");
      if (ed === undefined) throw new Error("missing Ed25519 entry");
      const duplicate = (header: string) => {
        const members = parseDictionary(header);
        const member = members.get(ed.label);
        if (member === undefined) throw new Error("missing Ed25519 member");
        members.set("dup", member);
        return serializeDictionary(members);
      };
      const { resolver } = await resolverFor("OKP");
      const request = new Request(vector.target_url, {
        headers: {
          signature: duplicate(vector.signature),
          "signature-input": duplicate(vector.signature_input),
          ...("signature_agent" in vector && vector.signature_agent
            ? { "signature-agent": vector.signature_agent }
            : {}),
        },
      });
      await expect(verify(request, { now, resolver })).rejects.toMatchObject({
        code: "LabelRequired",
      });
      await expect(
        verify(request, { now, resolver, label: ed.label })
      ).resolves.toMatchObject({ label: ed.label });
    });
  }
);

describe("nonce", () => {
  it("is absent when omitted", async () => {
    const signer = await signerFromJWK(ed25519Jwk);
    const fields = await sign(new Request("https://example.com"), {
      signer,
      created,
      expires,
    });
    expect(fields.signatureInput).not.toContain(";nonce=");
  });

  it("generates canonical base64", () => {
    const nonce = generateNonce();
    expect(nonce).toMatch(/^[A-Za-z0-9+/]{86}==$/);
    expect(validateNonce(nonce)).toBe(true);
  });

  it("accepts canonical base64 and base64url only", () => {
    expect(validateNonce(base64Nonce)).toBe(true);
    expect(validateNonce(base64UrlNonce)).toBe(true);
    expect(validateNonce(`${base64UrlNonce}==`)).toBe(false);
    expect(validateNonce(base64Nonce.slice(0, -2))).toBe(false);
    expect(validateNonce(base64Nonce.replace("+", "-"))).toBe(false);
  });

  it("signs and verifies base64url compatibility nonces", async () => {
    const signer = await signerFromJWK(ed25519Jwk);
    const verifier = await verifierFromJWK(ed25519Jwk);
    const request = await signedRequest(
      new Request("https://example.com"),
      signer,
      { nonce: base64UrlNonce }
    );
    await expect(
      verify(request, { resolver: () => verifier, now })
    ).resolves.toMatchObject({ nonce: base64UrlNonce });
  });

  it.each([
    "",
    "abc",
    "A".repeat(85),
    "A".repeat(85) + "=",
    "A".repeat(85) + "+",
  ])("accepts RFC 9421 nonce %s", async (nonce) => {
    const signer = await signerFromJWK(ed25519Jwk);
    const verifier = await verifierFromJWK(ed25519Jwk);
    const request = await signedRequest(
      new Request("https://example.com"),
      signer,
      { nonce }
    );
    await expect(
      verify(request, { resolver: () => verifier, now })
    ).resolves.toMatchObject({ nonce });
  });
});

describe("synchronous signing", () => {
  it("applies the same profile as asynchronous signing", () => {
    const signer: WebBotSignerSync = {
      algorithm: "ed25519",
      keyid: "test-key",
      sign: () => new Uint8Array(64),
    };
    const request = new Request("https://example.com", {
      headers: {
        "signature-agent":
          'sig1="https://bot.example/.well-known/http-message-signatures-directory"',
      },
    });
    const fields = signSync(request, { signer, created, expires });
    expect(fields.signatureInput).toContain(
      '("@authority" "signature-agent";key="sig1")'
    );
    expect(fields.signatureInput).toContain(';alg="ed25519"');
    expect(fields.signature).toMatch(/^sig1=:/);
  });
});

describe("Signature-Agent coverage", () => {
  it("signs and authenticates the exact signature label member", async () => {
    const signer = await signerFromJWK(ed25519Jwk);
    const verifier = await verifierFromJWK(ed25519Jwk);
    const request = new Request("https://example.com", {
      headers: {
        "signature-agent": 'sig1="https://bot.example/card";type=cimd',
      },
    });
    const fields = await sign(request, { signer, created, expires });
    expect(fields.signatureInput).toContain('"signature-agent";key="sig1"');
    const resolver = vi.fn(() => verifier);
    const result = await verify(withSignature(request, fields), {
      resolver,
      now,
    });
    expect(resolver).toHaveBeenCalledWith({
      keyid: signer.keyid,
      algorithm: "ed25519",
      signatureAgent: {
        label: "sig1",
        uri: "https://bot.example/card",
        type: "cimd",
      },
    });
    expect(result.signatureAgent?.uri).toBe("https://bot.example/card");
  });

  it("rejects a missing matching header member while signing", async () => {
    const signer = await signerFromJWK(ed25519Jwk);
    const request = new Request("https://example.com", {
      headers: { "signature-agent": 'other="https://bot.example"' },
    });
    await expect(sign(request, { signer, created, expires })).rejects.toThrow(
      "Signature-Agent has no supported member sig1"
    );
  });

  it("rejects a member with an unsupported discovery type while signing", async () => {
    const signer = await signerFromJWK(ed25519Jwk);
    const request = new Request("https://example.com", {
      headers: {
        "signature-agent": 'sig1="https://bot.example";type=directory',
      },
    });
    await expect(sign(request, { signer, created, expires })).rejects.toThrow(
      "Signature-Agent has no supported member sig1"
    );
  });

  it("rejects whole-field-only coverage before resolution", async () => {
    const signer = await signerFromJWK(ed25519Jwk);
    const request = new Request("https://example.com", {
      headers: { "signature-agent": 'sig1="https://bot.example"' },
    });
    const fields = await createSignature(request, {
      signer,
      components: ["@authority", "signature-agent"],
      parameters: {
        created: Math.floor(created.getTime() / 1000),
        expires: Math.floor(expires.getTime() / 1000),
        keyid: signer.keyid,
        alg: signer.algorithm,
        tag: "web-bot-auth",
      },
    });
    const resolver = vi.fn(() => verifierFromJWK(ed25519Jwk));
    await expect(
      verify(withSignature(request, fields), { resolver, now })
    ).rejects.toMatchObject({
      message: "Verifier resolution failed",
      cause: {
        message: "signature must cover its own signature-agent member",
      },
    });
    expect(resolver).not.toHaveBeenCalled();
  });

  it("authenticates a member key independent from the signature label", async () => {
    const signer = await signerFromJWK(ed25519Jwk);
    const request = new Request("https://example.com", {
      headers: {
        "signature-agent":
          'sig1="https://one.example", sig2="https://two.example"',
      },
    });
    const fields = await createSignature(request, {
      signer,
      components: ["@authority", component("signature-agent", { key: "sig2" })],
      parameters: {
        created: Math.floor(created.getTime() / 1000),
        expires: Math.floor(expires.getTime() / 1000),
        keyid: signer.keyid,
        alg: signer.algorithm,
        tag: "web-bot-auth",
      },
    });
    const verifier = await verifierFromJWK(ed25519Jwk);
    const resolver = vi.fn(() => verifier);
    await expect(
      verify(withSignature(request, fields), { resolver, now })
    ).resolves.toMatchObject({
      signatureAgent: {
        label: "sig2",
        uri: "https://two.example",
      },
    });
    expect(resolver).toHaveBeenCalledWith(
      expect.objectContaining({
        signatureAgent: expect.objectContaining({ label: "sig2" }),
      })
    );
  });

  it.each(["complete", "reordered", "missing input", "missing path"])(
    "checks %s nested coverage without verifying the inner signature",
    async (coverage) => {
      const signer = await signerFromJWK(ed25519Jwk);
      const verifier = await verifierFromJWK(ed25519Jwk);
      const request = new Request("https://origin.example/resource", {
        headers: {
          "signature-agent":
            'agent="https://agent.example", browser="https://browser.example"',
        },
      });
      const agent = component("signature-agent", { key: "agent" });
      const browser = component("signature-agent", { key: "browser" });
      const innerInput = component("signature-input", { key: "agent" });
      const innerSignature = component("signature", { key: "agent" });
      // Use a component the outer profile does not independently require.
      const inner = await sign(request, {
        signer,
        label: "agent",
        created,
        expires: created,
        additionalComponents: ["@path"],
      });
      const innerRequest = withSignature(request, inner);
      const outer = await createSignature(innerRequest, {
        label: "browser",
        signer,
        components: [
          "@authority",
          ...(coverage === "reordered" ? [browser, agent] : [agent, browser]),
          innerSignature,
          ...(coverage === "missing input" ? [] : [innerInput]),
          ...(coverage === "missing path" ? [] : ["@path"]),
        ],
        parameters: {
          created: created.getTime() / 1000,
          expires: expires.getTime() / 1000,
          tag: "web-bot-auth",
          keyid: signer.keyid,
        },
      });
      const headers = appendSignature(innerRequest.headers, outer);
      const resolver = vi.fn(() => verifier);
      const result = verify(new Request(request, { headers }), {
        label: "browser",
        now,
        resolver,
      });
      if (coverage === "missing input" || coverage === "missing path") {
        await expect(result).rejects.toMatchObject({
          cause: {
            message:
              coverage === "missing input"
                ? "signature must cover Signature-Input member agent"
                : "signature must cover every component of Signature-Input member agent",
          },
        });
        expect(resolver).not.toHaveBeenCalled();
      } else {
        await expect(result).resolves.toMatchObject({
          signatureAgent: { label: "browser", uri: "https://browser.example" },
        });
        expect(resolver).toHaveBeenCalledTimes(1);
      }
    }
  );

  it("rejects req component confusion", async () => {
    const signer = await signerFromJWK(ed25519Jwk);
    const request = new Request("https://example.com", {
      headers: { "signature-agent": 'sig1="https://bot.example"' },
    });
    const requestDescriptor = {
      kind: "request",
      method: "GET",
      targetUri: request.url,
      fields: [
        { name: "signature-agent", value: 'sig1="https://bot.example"' },
      ],
    } satisfies import("http-message-sig").RequestDescriptor;
    const response = {
      kind: "response",
      status: 200,
      fields: [],
      request: requestDescriptor,
    } satisfies import("http-message-sig").ResponseDescriptor;
    const fields = await createSignature(response, {
      signer,
      components: [
        component("@authority", { req: true }),
        component("signature-agent", { req: true, key: "sig1" }),
      ],
      parameters: {
        created: Math.floor(created.getTime() / 1000),
        expires: Math.floor(expires.getTime() / 1000),
        keyid: signer.keyid,
        alg: signer.algorithm,
        tag: "web-bot-auth",
      },
    });
    const resolver = vi.fn(() => verifierFromJWK(ed25519Jwk));
    await expect(
      verify(withSignature(request, fields), { resolver, now })
    ).rejects.toThrow("req requires a response");
    expect(resolver).not.toHaveBeenCalled();
  });

  it("signs and verifies legacy whole-field form", async () => {
    const signer = await signerFromJWK(ed25519Jwk);
    const verifier = await verifierFromJWK(ed25519Jwk);
    const request = new Request("https://example.com", {
      headers: { "signature-agent": '"https://bot.example"' },
    });
    const fields = await sign(request, { signer, created, expires });
    expect(fields.signatureInput).toContain('"signature-agent"');
    expect(fields.signatureInput).not.toContain('"signature-agent";key=');
    await expect(
      verify(withSignature(request, fields), {
        resolver: () => verifier,
        now,
      })
    ).resolves.toMatchObject({
      signatureAgent: { uri: "https://bot.example" },
    });
  });
});

describe("verification policy", () => {
  it("resolves the algorithm from the key when alg is absent", async () => {
    const signer = await signerFromJWK(ed25519Jwk);
    const verifier = await verifierFromJWK(ed25519Jwk);
    const request = new Request("https://example.com");
    const fields = await createSignature(request, {
      signer,
      components: ["@authority"],
      parameters: {
        created: created.getTime() / 1000,
        expires: expires.getTime() / 1000,
        keyid: signer.keyid,
        tag: "web-bot-auth",
      },
    });
    await expect(
      verify(withSignature(request, fields), { resolver: () => verifier, now })
    ).resolves.toMatchObject({ algorithm: "ed25519" });
  });

  it("rejects algorithm mismatch", async () => {
    const signer = await signerFromJWK(ed25519Jwk);
    const request = await signedRequest(
      new Request("https://example.com"),
      signer
    );
    const mismatched: WebBotVerifier = {
      algorithm: "rsa-pss-sha512",
      keyid: signer.keyid,
      verify: () => true,
    };
    await expect(
      verify(request, { resolver: () => mismatched, now })
    ).rejects.toThrow("does not match");
  });

  it("rejects resolved keyid mismatch before crypto", async () => {
    const signer = await signerFromJWK(ed25519Jwk);
    const request = await signedRequest(
      new Request("https://example.com"),
      signer
    );
    const verifier: WebBotVerifier = {
      algorithm: "ed25519",
      keyid: "wrong-key",
      verify: vi.fn(() => true),
    };
    await expect(
      verify(request, { resolver: () => verifier, now })
    ).rejects.toMatchObject({
      message: "Verifier resolution failed",
      cause: { message: "resolved verifier keyid does not match signed keyid" },
    });
    expect(verifier.verify).not.toHaveBeenCalled();
  });

  it.each([
    {
      name: "future",
      signedCreated: new Date("2025-01-01T00:31:00Z"),
      signedExpires: expires,
      maxAge: 3600,
      error: "future",
    },
    {
      name: "expired",
      signedCreated: created,
      signedExpires: new Date("2025-01-01T00:29:59Z"),
      maxAge: 3600,
      error: "expired",
    },
    {
      name: "too old",
      signedCreated: created,
      signedExpires: expires,
      maxAge: 60,
      error: "too old",
    },
  ])(
    "rejects $name signatures",
    async ({ signedCreated, signedExpires, maxAge, error }) => {
      const signer = await signerFromJWK(ed25519Jwk);
      const verifier = await verifierFromJWK(ed25519Jwk);
      const request = await signedRequest(
        new Request("https://example.com"),
        signer,
        {
          created: signedCreated,
          expires: signedExpires,
        }
      );
      await expect(
        verify(request, { resolver: () => verifier, now, maxAge })
      ).rejects.toThrow(error);
    }
  );

  it("runs replay validation after authentication", async () => {
    const signer = await signerFromJWK(ed25519Jwk);
    const verifier = await verifierFromJWK(ed25519Jwk);
    const nonce = generateNonce();
    const request = await signedRequest(
      new Request("https://example.com"),
      signer,
      { nonce }
    );
    const validate = vi.fn(() => false);
    await expect(
      verify(request, { resolver: () => verifier, now, validate })
    ).rejects.toThrow("profile validation");
    expect(validate).toHaveBeenCalledWith(
      expect.objectContaining({ nonce, verifier })
    );
  });
});

describe("JWK binding", () => {
  it("rejects conflicting JWK alg", async () => {
    await expect(
      signerFromJWK({ ...ed25519Jwk, alg: "PS512" })
    ).rejects.toThrow("Ed25519 JWK alg");
  });

  it("rejects non-ML-DSA-44 AKP keys", async () => {
    await expect(
      verifierFromJWK({ ...mldsa44Jwk, alg: "ML-DSA-65" })
    ).rejects.toThrow("Ed25519, ML-DSA-44, or RSA-PSS/SHA-512");
    await expect(
      verifierFromJWK({ kty: "AKP", alg: "ML-DSA-44" })
    ).rejects.toThrow("ML-DSA-44 JWK requires pub");
  });

  it("rejects ML-DSA-44 signer JWKs restricted from signing", async () => {
    await expect(
      signerFromJWK({ ...mldsa44Jwk, key_ops: ["verify"] })
    ).rejects.toThrow();
    await expect(
      signerFromJWK({ ...mldsa44Jwk, use: "enc" })
    ).rejects.toThrow();
  });
});

describe("ML-DSA-44", () => {
  it("signs, verifies, and applies precedence on single and dual requests", async () => {
    const [edSigner, edVerifier, pqSigner, pqVerifier] = await Promise.all([
      signerFromJWK(ed25519Jwk),
      verifierFromJWK(ed25519Jwk),
      signerFromJWK(mldsa44Jwk),
      verifierFromJWK(mldsa44Jwk),
    ]);
    const verifiers = new Map([
      [edVerifier.keyid, edVerifier],
      [pqVerifier.keyid, pqVerifier],
    ]);
    const resolver = ({ keyid }: { readonly keyid: string }) => {
      const v = verifiers.get(keyid);
      if (v === undefined) throw new Error(`unknown key ${keyid}`);
      return v;
    };

    const single = new Request("https://example.com", {
      headers: { "signature-agent": 'sig1="https://bot.example"' },
    });
    await expect(
      verify(await signedRequest(single, pqSigner), { resolver, now })
    ).resolves.toMatchObject({
      algorithm: "ml-dsa-44",
      keyid: pqSigner.keyid,
      signatureAgent: { label: "sig1", uri: "https://bot.example" },
    });

    const base = new Request("https://example.com", {
      headers: {
        "signature-agent":
          'sig1="https://bot.example", sig2="https://bot.example"',
      },
    });
    const headers = appendSignature(
      appendSignature(
        base.headers,
        await sign(base, { signer: edSigner, label: "sig1", created, expires })
      ),
      await sign(base, { signer: pqSigner, label: "sig2", created, expires })
    );
    const dual = new Request(base, { headers });

    const spyResolver = vi.fn(resolver);
    await expect(
      verify(dual, { resolver: spyResolver, now })
    ).resolves.toMatchObject({ algorithm: "ml-dsa-44", label: "sig2" });
    expect(spyResolver).toHaveBeenCalledTimes(1);

    for (const opts of [
      { algorithms: ["ed25519", "ml-dsa-44"] as const },
      { algorithms: ["ed25519"] as const },
      { label: "sig1" },
    ]) {
      await expect(
        verify(dual, { ...opts, resolver, now })
      ).resolves.toMatchObject({ algorithm: "ed25519", label: "sig1" });
    }

    const tampered = new Headers(headers);
    tampered.set(
      "signature",
      (headers.get("signature") ?? "").replace(
        /sig2=:([A-Za-z0-9+/])/,
        (_, ch: string) => `sig2=:${ch === "A" ? "B" : "A"}`
      )
    );
    await expect(
      verify(new Request(base, { headers: tampered }), { resolver, now })
    ).rejects.toThrow("Signature verification failed");

    const malformed = new Headers(headers);
    malformed.set(
      "signature-input",
      (headers.get("signature-input") ?? "").replace(
        /(sig2=\([^)]*\));created=\d+;/,
        "$1;"
      )
    );
    await expect(
      verify(new Request(base, { headers: malformed }), { resolver, now })
    ).rejects.toThrow("created");

    expect(listSignatures(dual)).toEqual([
      { label: "sig1", algorithm: "ed25519", keyid: edSigner.keyid },
      { label: "sig2", algorithm: "ml-dsa-44", keyid: pqSigner.keyid },
    ]);
  });

  it("ignores non-web-bot-auth signatures and rejects ambiguous ties", async () => {
    const [edSigner, edVerifier] = await Promise.all([
      signerFromJWK(ed25519Jwk),
      verifierFromJWK(ed25519Jwk),
    ]);
    const base = new Request("https://example.com");
    const wba = await sign(base, {
      signer: edSigner,
      label: "sig1",
      created,
      expires,
    });
    const params = {
      created: Math.floor(created.getTime() / 1000),
      expires: Math.floor(expires.getTime() / 1000),
      keyid: edSigner.keyid,
    };
    const withExtra = (other: SignatureFields) =>
      new Request(base, {
        headers: appendSignature(appendSignature(base.headers, wba), other),
      });

    const foreign = await createSignature(base, {
      signer: edSigner,
      label: "cdn",
      components: ["@authority"],
      parameters: { ...params, alg: edSigner.algorithm, tag: "other-app" },
    });
    await expect(
      verify(withExtra(foreign), { resolver: () => edVerifier, now })
    ).resolves.toMatchObject({ label: "sig1", algorithm: "ed25519" });

    const tied = await sign(base, {
      signer: edSigner,
      label: "sig2",
      created,
      expires,
    });
    const noAlg = await createSignature(base, {
      signer: edSigner,
      label: "sig2",
      components: ["@authority"],
      parameters: { ...params, tag: "web-bot-auth" },
    });
    for (const extra of [tied, noAlg]) {
      await expect(
        verify(withExtra(extra), { resolver: () => edVerifier, now })
      ).rejects.toThrow("explicit label is required");
    }
  });
});
