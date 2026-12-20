import { parseDictionary, type Dictionary } from "structured-headers";
import { encode } from "./base64";
import { SignatureError, SignatureErrorCode } from "./errors";

export type ContentDigestAlgorithm = "sha-256" | "sha-512";

function isContentDigestAlgorithm(
  name: string
): name is ContentDigestAlgorithm {
  return name === "sha-256" || name === "sha-512";
}

async function digest(
  algorithm: ContentDigestAlgorithm,
  content: BufferSource
): Promise<string> {
  return encode(new Uint8Array(await crypto.subtle.digest(algorithm, content)));
}

export async function createContentDigest(
  content: BufferSource | string,
  algorithm: ContentDigestAlgorithm = "sha-256"
): Promise<string> {
  if (!isContentDigestAlgorithm(algorithm)) {
    throw new SignatureError(
      SignatureErrorCode.UnsupportedFeature,
      `Unsupported Content-Digest algorithm ${algorithm}`
    );
  }
  const bytes =
    typeof content === "string" ? new TextEncoder().encode(content) : content;
  return `${algorithm}=:${await digest(algorithm, bytes)}:`;
}

function parseContentDigest(
  field: string
): [ContentDigestAlgorithm, ArrayBuffer][] {
  let dictionary: Dictionary;
  try {
    dictionary = parseDictionary(field);
  } catch (error) {
    throw new SignatureError(
      SignatureErrorCode.MalformedField,
      "Malformed Content-Digest",
      error
    );
  }
  if (dictionary.size === 0) {
    throw new SignatureError(
      SignatureErrorCode.MissingField,
      "Missing Content-Digest"
    );
  }
  const digests: [ContentDigestAlgorithm, ArrayBuffer][] = [];
  for (const [algorithm, [value]] of dictionary) {
    if (!isContentDigestAlgorithm(algorithm)) continue;
    if (!(value instanceof ArrayBuffer)) {
      throw new SignatureError(
        SignatureErrorCode.MalformedField,
        `Content-Digest ${algorithm} must be a Byte Sequence`
      );
    }
    digests.push([algorithm, value]);
  }
  return digests;
}

export async function verifyContentDigest(
  field: string | null,
  content: BufferSource
): Promise<void> {
  const digests = parseContentDigest(field ?? "");
  if (digests.length === 0) {
    throw new SignatureError(
      SignatureErrorCode.UnsupportedFeature,
      "Content-Digest has no sha-256 or sha-512 digest"
    );
  }
  for (const [algorithm, value] of digests) {
    if (encode(new Uint8Array(value)) !== (await digest(algorithm, content))) {
      throw new SignatureError(
        SignatureErrorCode.VerificationFailed,
        `Content-Digest ${algorithm} does not match the content`
      );
    }
  }
}
