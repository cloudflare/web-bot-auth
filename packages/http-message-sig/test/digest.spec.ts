import { describe, expect, it } from "vitest";
import {
  createContentDigest,
  SignatureErrorCode,
  verifyContentDigest,
  type ContentDigestAlgorithm,
} from "../src";

const content = '{"hello": "world"}';
const bytes = new TextEncoder().encode(content);
const sha256 = "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:";
const sha512 =
  "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:";

describe("Content-Digest", () => {
  it("creates and verifies the RFC 9530 Appendix D digests", async () => {
    expect(await createContentDigest(content)).toBe(sha256);
    expect(await createContentDigest(content, "sha-512")).toBe(sha512);
    await expect(
      verifyContentDigest(`${sha256}, ${sha512}, md5=:AAAA:`, bytes)
    ).resolves.toBeUndefined();
  });

  it("rejects creating an unsupported algorithm", async () => {
    await expect(
      createContentDigest(content, "sha-1" as ContentDigestAlgorithm)
    ).rejects.toMatchObject({ code: SignatureErrorCode.UnsupportedFeature });
  });

  it.each([
    [null, SignatureErrorCode.MissingField],
    ["", SignatureErrorCode.MissingField],
    ["sha-256=1", SignatureErrorCode.MalformedField],
    [`${sha256}, sha-512=:AAAA:`, SignatureErrorCode.VerificationFailed],
    ["md5=:AAAA:", SignatureErrorCode.UnsupportedFeature],
  ])("rejects the Content-Digest %s", async (field, code) => {
    await expect(verifyContentDigest(field, bytes)).rejects.toMatchObject({
      code,
    });
  });
});
