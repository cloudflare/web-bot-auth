import { component, verifySignature } from "http-message-sig";
import type { RequestDescriptor, ResponseDescriptor } from "http-message-sig";
import { describe, expect, it } from "vite-plus/test";
import { base64 } from "../src/base64";
import { verifierFromJWK } from "../src/crypto";
import vectors from "./test_data/web_bot_auth_directory_response_v1.json";

describe.each(vectors)("directory response vector: $name", (vector) => {
  it("has a valid content digest and core signature", async () => {
    const digest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(vector.response.body)
    );
    expect(vector.response.headers["content-digest"]).toBe(
      `sha-256=:${base64(new Uint8Array(digest))}:`
    );

    const request = {
      kind: "request",
      method: vector.request.method,
      targetUri: vector.request.target_url,
      fields: Object.entries(vector.request.headers).map(([name, value]) => ({
        name,
        value,
      })),
    } satisfies RequestDescriptor;
    const response = {
      kind: "response",
      status: vector.response.status,
      fields: Object.entries(vector.response.headers).map(([name, value]) => ({
        name,
        value,
      })),
      request,
    } satisfies ResponseDescriptor;
    const publicKeys =
      "public_keys" in vector && vector.public_keys !== undefined
        ? vector.public_keys
        : vector.public_key !== undefined
          ? [vector.public_key]
          : [];
    expect(publicKeys.length).toBeGreaterThan(0);

    for (const [index, publicKey] of publicKeys.entries()) {
      const label = `binding${index}`;
      const verifier = await verifierFromJWK(publicKey);
      await expect(
        verifySignature(response, {
          label,
          policy: {
            algorithms: ["ed25519", "ml-dsa-44"],
            requiredComponents: [
              component("@authority", { req: true }),
              "content-digest",
            ],
            requiredParameters: ["created", "expires", "keyid", "alg", "tag"],
            now: 1_735_689_600,
          },
          resolveVerifier: () => verifier,
        })
      ).resolves.toMatchObject({ verifier, label });
    }
  });
});
