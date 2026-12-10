import { webcrypto } from "http-message-sig";
import { jwkThumbprint as jwkToKeyID } from "jsonwebkey-thumbprint";
import type {
  WebBotAlgorithm,
  WebBotJsonWebKey,
  WebBotSigner,
  WebBotVerifier,
} from "./index";

type Base64Uint8Array = Uint8Array & {
  toBase64?: (options?: {
    alphabet?: "base64" | "base64url";
    omitPadding?: boolean;
  }) => string;
};

function base64Url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer) as Base64Uint8Array;
  if (typeof bytes.toBase64 === "function") {
    return bytes.toBase64({ alphabet: "base64url", omitPadding: true });
  }
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

async function keyid(jwk: WebBotJsonWebKey): Promise<string> {
  return jwkToKeyID(
    jwk,
    (value) => crypto.subtle.digest("SHA-256", value),
    base64Url
  );
}

function jwkAlgorithm(jwk: WebBotJsonWebKey): WebBotAlgorithm {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") {
    if (jwk.alg !== undefined && jwk.alg !== "Ed25519" && jwk.alg !== "EdDSA") {
      throw new Error("Ed25519 JWK alg must be Ed25519 or EdDSA when present");
    }
    return "ed25519";
  }
  if (jwk.kty === "AKP" && jwk.alg === "ML-DSA-44") {
    if (typeof jwk.pub !== "string") {
      throw new Error("ML-DSA-44 JWK requires pub");
    }
    return "ml-dsa-44";
  }
  if (jwk.kty === "RSA" && (jwk.alg === undefined || jwk.alg === "PS512")) {
    return "rsa-pss-sha512";
  }
  throw new Error("JWK must be Ed25519, ML-DSA-44, or RSA-PSS/SHA-512");
}

function importAlgorithm(
  algorithm: WebBotAlgorithm
): AlgorithmIdentifier | RsaHashedImportParams {
  switch (algorithm) {
    case "ed25519":
      return { name: "Ed25519" };
    case "ml-dsa-44":
      return { name: "ML-DSA-44" };
    case "rsa-pss-sha512":
      return { name: "RSA-PSS", hash: "SHA-512" };
  }
}

function publicJwk(
  jwk: WebBotJsonWebKey,
  algorithm: WebBotAlgorithm
): WebBotJsonWebKey {
  switch (algorithm) {
    case "ed25519":
      return { kty: "OKP", crv: "Ed25519", alg: "EdDSA", x: jwk.x };
    case "ml-dsa-44":
      return { kty: "AKP", alg: "ML-DSA-44", pub: jwk.pub };
    case "rsa-pss-sha512":
      return { kty: "RSA", alg: "PS512", e: jwk.e, n: jwk.n };
  }
}

export async function signerFromJWK(
  jwk: WebBotJsonWebKey
): Promise<WebBotSigner> {
  const algorithm = jwkAlgorithm(jwk);
  // Some Web Crypto runtimes only accept the legacy EdDSA label.
  const importJwk = jwk.alg === "Ed25519" ? { ...jwk, alg: undefined } : jwk;
  const key = await crypto.subtle.importKey(
    "jwk",
    importJwk,
    importAlgorithm(algorithm),
    false,
    ["sign"]
  );
  const signer = webcrypto.signer(key);
  if (signer.algorithm !== algorithm) {
    throw new Error("imported CryptoKey algorithm does not match JWK");
  }
  return Object.freeze({
    algorithm,
    keyid: await keyid(jwk),
    sign(data: Uint8Array) {
      return signer.sign(data);
    },
  });
}

export async function verifierFromJWK(
  jwk: WebBotJsonWebKey
): Promise<WebBotVerifier> {
  const algorithm = jwkAlgorithm(jwk);
  const key = await crypto.subtle.importKey(
    "jwk",
    publicJwk(jwk, algorithm),
    importAlgorithm(algorithm),
    false,
    ["verify"]
  );
  const verifier = webcrypto.verifier(key);
  if (verifier.algorithm !== algorithm) {
    throw new Error("imported CryptoKey algorithm does not match JWK");
  }
  return Object.freeze({
    algorithm,
    keyid: await keyid(jwk),
    verify(data: Uint8Array, signature: Uint8Array) {
      return verifier.verify(data, signature);
    },
  });
}
