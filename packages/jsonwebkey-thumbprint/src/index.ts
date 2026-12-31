const encoder = new TextEncoder();

export type ThumbprintJwk = JsonWebKey & {
  readonly pub?: string;
};

// Computes the first part of the JWK thumbprint as defined in RFC 7638
// jwk is the JWK to compute the thumbprint for
export const jwkThumbprintPreCompute = (jwk: ThumbprintJwk): Uint8Array => {
  switch (jwk.kty) {
    // Defined in Section 6 of RFC 9964
    case "AKP":
      if (typeof jwk.alg !== "string" || typeof jwk.pub !== "string") {
        throw new Error("AKP JWK requires alg and pub");
      }
      return encoder.encode(
        `{"alg":${JSON.stringify(jwk.alg)},"kty":"AKP","pub":${JSON.stringify(jwk.pub)}}`
      );
    // Defined in Section 3.2 of RFC 7638
    case "EC":
      if (
        typeof jwk.crv !== "string" ||
        typeof jwk.x !== "string" ||
        typeof jwk.y !== "string"
      ) {
        throw new Error("EC JWK requires crv, x, and y");
      }
      return encoder.encode(
        `{"crv":${JSON.stringify(jwk.crv)},"kty":"EC","x":${JSON.stringify(jwk.x)},"y":${JSON.stringify(jwk.y)}}`
      );
    // Defined in Appendix A.3 of RFC 8037
    case "OKP":
      if (typeof jwk.crv !== "string" || typeof jwk.x !== "string") {
        throw new Error("OKP JWK requires crv and x");
      }
      return encoder.encode(
        `{"crv":${JSON.stringify(jwk.crv)},"kty":"OKP","x":${JSON.stringify(jwk.x)}}`
      );
    // Defined in Section 3.2 of RFC 7638
    case "RSA":
      if (typeof jwk.e !== "string" || typeof jwk.n !== "string") {
        throw new Error("RSA JWK requires e and n");
      }
      return encoder.encode(
        `{"e":${JSON.stringify(jwk.e)},"kty":"RSA","n":${JSON.stringify(jwk.n)}}`
      );
    default:
      throw new Error("Unsupported key type");
  }
};

// The JWK thumbprint is defined in Section 3 of RFC 7638
// jwk is the JWK to compute the thumbprint for
// hash is the hash function to use (e.g. SHA-256)
// encode is the function to encode the hash value (e.g. base64url)
export const jwkThumbprint = async (
  jwk: ThumbprintJwk,
  hash: (b: BufferSource) => Promise<ArrayBuffer>,
  encode: (s: ArrayBuffer) => string
): Promise<string> => {
  const precomputed = jwkThumbprintPreCompute(jwk);
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- WebCrypto types exclude shared memory.
  const hashValue = await hash(precomputed as BufferSource);
  return encode(hashValue);
};
