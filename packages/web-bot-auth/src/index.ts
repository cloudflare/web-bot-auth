import {
  component,
  createSignature,
  createSignatureSync,
  SignatureError,
  SignatureErrorCode,
  verifySignature,
  type ComponentDescriptor,
  type RequestDescriptor,
  type SignatureComponent,
  type SignatureFields,
  type Signer,
  type SignerSync,
  type UntrustedSignatureCandidate,
  type VerifiedSignature,
  type Verifier,
} from "http-message-sig";
import { jwkThumbprint as jwkToKeyID } from "jsonwebkey-thumbprint";
import { isInnerList, parseDictionary } from "structured-headers";
import {
  parseRegistry,
  parseSignatureAgentCard,
  parseSignatureAgentHeader,
  type JSONWebKeySet,
  type SignatureAgentCard,
  type SignatureAgentDiscoveryType,
  type SignatureAgentEntry,
  type SignatureAgentHeader,
  type WebBotAuthMetadata,
  type WebBotJsonWebKey,
} from "./registry";

export { jwkToKeyID };
export {
  parseRegistry,
  parseSignatureAgentCard,
  parseSignatureAgentHeader,
  type JSONWebKeySet,
  type SignatureAgentCard,
  type SignatureAgentDiscoveryType,
  type SignatureAgentEntry,
  type SignatureAgentHeader,
  type WebBotAuthMetadata,
  type WebBotJsonWebKey,
};
export type { RequestDescriptor, SignatureFields } from "http-message-sig";

export const HTTP_MESSAGE_SIGNATURE_TAG = "web-bot-auth";
export const SIGNATURE_AGENT_HEADER = "signature-agent";
export const HTTP_MESSAGE_SIGNATURES_DIRECTORY =
  "/.well-known/http-message-signatures-directory";
export const NONCE_LENGTH_IN_BYTES = 64;

export type WebBotAlgorithm = "ed25519" | "rsa-pss-sha512" | "ml-dsa-44";

export const DEFAULT_ALGORITHMS: readonly WebBotAlgorithm[] = Object.freeze([
  "ml-dsa-44",
  "ed25519",
  "rsa-pss-sha512",
]);

function isWebBotAlgorithm(algorithm: string): algorithm is WebBotAlgorithm {
  return (
    algorithm === "ed25519" ||
    algorithm === "rsa-pss-sha512" ||
    algorithm === "ml-dsa-44"
  );
}

export interface WebBotSigner extends Signer {
  readonly algorithm: WebBotAlgorithm;
  readonly keyid: string;
}

export interface WebBotSignerSync extends SignerSync {
  readonly algorithm: WebBotAlgorithm;
  readonly keyid: string;
}

export interface WebBotVerifier extends Verifier {
  readonly algorithm: WebBotAlgorithm;
  readonly keyid: string;
}

export interface SignOptions {
  readonly signer: WebBotSigner;
  readonly expires: Date;
  readonly created?: Date;
  readonly nonce?: string;
  readonly label?: string;
  readonly signatureAgentKey?: string;
  readonly target?: "@authority" | "@target-uri";
  readonly additionalComponents?: readonly SignatureComponent[];
}

export interface SignSyncOptions extends Omit<SignOptions, "signer"> {
  readonly signer: WebBotSignerSync;
}

export interface UntrustedWebBotSignatureCandidate {
  readonly keyid: string;
  readonly algorithm?: WebBotAlgorithm;
  readonly signatureAgent?: SignatureAgentEntry;
}

export interface UntrustedWebBotSignatureInfo {
  readonly label: string;
  readonly algorithm?: string;
  readonly keyid?: string;
}

export interface VerifiedWebBotSignature<
  V extends WebBotVerifier = WebBotVerifier,
> extends VerifiedSignature<V> {
  readonly keyid: string;
  readonly created: Date;
  readonly expires: Date;
  readonly tag: typeof HTTP_MESSAGE_SIGNATURE_TAG;
  readonly nonce?: string;
  readonly signatureAgent?: SignatureAgentEntry;
}

export interface VerifyOptions<V extends WebBotVerifier = WebBotVerifier> {
  /**
   * Return the verifier for `candidate.keyid`, or `undefined` if unknown.
   * Without `label`, `verify` tries the next signature only on `undefined`.
   */
  readonly resolver: (
    candidate: UntrustedWebBotSignatureCandidate
  ) => V | undefined | Promise<V | undefined>;
  readonly algorithms?: readonly WebBotAlgorithm[];
  readonly requiredComponents?: readonly SignatureComponent[];
  readonly requiredParameters?: readonly string[];
  readonly label?: string;
  readonly maxAge?: number;
  readonly clockSkew?: number;
  readonly now?: Date;
  readonly validate?: (
    signature: VerifiedWebBotSignature<V>
  ) => boolean | void | Promise<boolean | void>;
}

function policyError(message: string): never {
  throw new SignatureError(SignatureErrorCode.PolicyViolation, message);
}

function seconds(date: Date, name: string): number {
  const milliseconds = date.getTime();
  if (!Number.isFinite(milliseconds)) {
    return policyError(`${name} must be a valid date`);
  }
  return Math.floor(milliseconds / 1000);
}

type Base64Uint8Array = Uint8Array & {
  toBase64?: (options?: {
    alphabet?: "base64" | "base64url";
    omitPadding?: boolean;
  }) => string;
};

const DEFAULT_REQUIRED_PARAMETERS: readonly string[] = Object.freeze([
  "created",
  "expires",
  "keyid",
  "tag",
]);
const EMPTY_COMPONENTS: readonly SignatureComponent[] = Object.freeze([]);

function base64(bytes: Uint8Array): string {
  const value = bytes as Base64Uint8Array;
  if (typeof value.toBase64 === "function") return value.toBase64();
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64Url(bytes: Uint8Array): string {
  const value = bytes as Base64Uint8Array;
  if (typeof value.toBase64 === "function") {
    return value.toBase64({ alphabet: "base64url", omitPadding: true });
  }
  return base64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function decodeBase64(value: string): Uint8Array | undefined {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const remainder = normalized.length % 4;
  if (remainder === 1) return undefined;
  const padded = normalized + "=".repeat((4 - remainder) % 4);
  try {
    return Uint8Array.from(atob(padded), (character) =>
      character.charCodeAt(0)
    );
  } catch {
    return undefined;
  }
}

export function generateNonce(): string {
  const nonce = new Uint8Array(NONCE_LENGTH_IN_BYTES);
  crypto.getRandomValues(nonce);
  return base64(nonce);
}

export function validateNonce(nonce: unknown): nonce is string {
  if (typeof nonce !== "string") return false;
  const decoded = decodeBase64(nonce);
  return (
    decoded !== undefined &&
    decoded.length === NONCE_LENGTH_IN_BYTES &&
    (base64(decoded) === nonce || base64Url(decoded) === nonce)
  );
}

function requestHeader(
  request: Request | RequestDescriptor,
  name: string
): string | undefined {
  if ("kind" in request) {
    let result: string | undefined;
    for (const field of request.fields) {
      if (field.name.toLowerCase() !== name) continue;
      const value = field.value.replace(/\r\n[\t ]+/g, " ").trim();
      result = result === undefined ? value : `${result}, ${value}`;
    }
    return result;
  }
  return request.headers.get(name) ?? undefined;
}

interface VerifyCache {
  inputs?: ReturnType<typeof parseDictionary>;
  signatureAgent?: SignatureAgentHeader | null;
}

function signingSignatureAgent(
  request: Request | RequestDescriptor,
  key: string
): SignatureComponent | undefined {
  const header = requestHeader(request, SIGNATURE_AGENT_HEADER);
  if (header === undefined) return undefined;
  const parsed = parseSignatureAgentHeader(header);
  if (parsed.kind === "legacy") {
    const entry = parsed.entries[0];
    if (entry === undefined) return policyError("Signature-Agent is empty");
    return SIGNATURE_AGENT_HEADER;
  }
  const entry = parsed.entries.find((candidate) => candidate.label === key);
  if (entry === undefined) {
    return policyError(`Signature-Agent has no supported member ${key}`);
  }
  return component(SIGNATURE_AGENT_HEADER, { key });
}

function hasNoParameters(
  parameters: ComponentDescriptor["parameters"]
): boolean {
  for (const _ in parameters) return false;
  return true;
}

function hasExactBareTarget(
  components: readonly ComponentDescriptor[]
): boolean {
  for (const { name, parameters } of components) {
    if (
      (name === "@authority" || name === "@target-uri") &&
      hasNoParameters(parameters)
    ) {
      return true;
    }
  }
  return false;
}

function getParsedSignatureAgent(
  request: Request | RequestDescriptor,
  cache: VerifyCache
): SignatureAgentHeader | undefined {
  if (cache.signatureAgent !== undefined) {
    return cache.signatureAgent ?? undefined;
  }
  const header = requestHeader(request, SIGNATURE_AGENT_HEADER);
  if (header === undefined) {
    cache.signatureAgent = null;
    return undefined;
  }
  const parsed = parseSignatureAgentHeader(header);
  cache.signatureAgent = parsed;
  return parsed;
}

function verifiedSignatureAgent(
  request: Request | RequestDescriptor,
  label: string,
  components: readonly ComponentDescriptor[],
  cache: VerifyCache
): SignatureAgentEntry | undefined {
  const parsed = getParsedSignatureAgent(request, cache);
  if (parsed === undefined) return undefined;
  if (parsed.kind === "legacy") {
    let covered = false;
    for (const { name, parameters } of components) {
      if (name === SIGNATURE_AGENT_HEADER && hasNoParameters(parameters)) {
        covered = true;
        break;
      }
    }
    if (!covered) {
      return policyError(`signature must cover ${SIGNATURE_AGENT_HEADER}`);
    }
    const entry = parsed.entries[0];
    if (entry === undefined) return policyError("Signature-Agent is empty");
    return Object.freeze({ ...entry });
  }
  let matchedLabel = false;
  let singleKey: string | undefined;
  let keyCount = 0;
  for (const { name, parameters } of components) {
    if (name !== SIGNATURE_AGENT_HEADER || typeof parameters.key !== "string") {
      continue;
    }
    let paramCount = 0;
    for (const _ in parameters) paramCount += 1;
    if (paramCount !== 1) continue;
    keyCount += 1;
    if (parameters.key === label) matchedLabel = true;
    singleKey = parameters.key;
  }
  const key = matchedLabel ? label : keyCount === 1 ? singleKey : undefined;
  if (key === undefined) {
    return policyError(
      `signature must cover its own ${SIGNATURE_AGENT_HEADER} member`
    );
  }
  const entry = parsed.entries.find((candidate) => candidate.label === key);
  if (entry === undefined) {
    return policyError(`Signature-Agent has no supported member ${key}`);
  }
  return Object.freeze({ ...entry });
}

function assertNestedCoverage(
  request: Request | RequestDescriptor,
  components: readonly ComponentDescriptor[],
  cache: VerifyCache
): void {
  let nestedKeys: string[] | undefined;
  for (const { name, parameters } of components) {
    if (name === "signature" && typeof parameters.key === "string") {
      (nestedKeys ??= []).push(parameters.key);
    }
  }
  if (nestedKeys === undefined) return;

  const inputs = (cache.inputs ??= parseDictionary(
    requestHeader(request, "signature-input") ?? ""
  ));
  for (const key of nestedKeys) {
    const input = inputs.get(key);
    const coversInput = components.some(
      ({ name, parameters }) =>
        name === "signature-input" && parameters.key === key
    );
    if (!coversInput || input === undefined || !isInnerList(input)) {
      return policyError(`signature must cover Signature-Input member ${key}`);
    }
    for (const [name, parameters] of input[0]) {
      const covered = components.some(
        (outer) =>
          outer.name === name &&
          Object.keys(outer.parameters).length === parameters.size &&
          [...parameters].every(
            ([parameter, value]) => outer.parameters[parameter] === value
          )
      );
      if (!covered) {
        return policyError(
          `signature must cover every component of Signature-Input member ${key}`
        );
      }
    }
  }
}

function signingOptions(
  request: Request | RequestDescriptor,
  options: Omit<SignOptions, "signer"> & {
    readonly signer: Pick<WebBotSigner, "algorithm" | "keyid">;
  }
) {
  if (!isWebBotAlgorithm(options.signer.algorithm)) {
    return policyError("signer algorithm is unsupported");
  }
  if (options.signer.keyid === "") {
    return policyError("signer keyid must not be empty");
  }
  const label = options.label ?? "sig1";
  const created = seconds(options.created ?? new Date(), "created");
  const expires = seconds(options.expires, "expires");
  if (created > expires)
    return policyError("created must not be after expires");
  const agentComponent = signingSignatureAgent(
    request,
    options.signatureAgentKey ?? label
  );
  const components: SignatureComponent[] = [options.target ?? "@authority"];
  if (agentComponent !== undefined) {
    components.push(agentComponent);
  }
  if (options.additionalComponents !== undefined) {
    components.push(...options.additionalComponents);
  }
  return {
    label,
    components,
    parameters: {
      created,
      keyid: options.signer.keyid,
      alg: options.signer.algorithm,
      expires,
      nonce: options.nonce,
      tag: HTTP_MESSAGE_SIGNATURE_TAG,
    },
  };
}

export async function sign(
  request: Request | RequestDescriptor,
  options: SignOptions
): Promise<SignatureFields> {
  return createSignature(request, {
    ...signingOptions(request, options),
    signer: options.signer,
  });
}

export function signSync(
  request: Request | RequestDescriptor,
  options: SignSyncOptions
): SignatureFields {
  return createSignatureSync(request, {
    ...signingOptions(request, options),
    signer: options.signer,
  });
}

function profileCandidate(
  request: Request | RequestDescriptor,
  candidate: UntrustedSignatureCandidate,
  cache: VerifyCache
): UntrustedWebBotSignatureCandidate {
  const { algorithm, parameters, components, label } = candidate;
  if (algorithm !== undefined && !isWebBotAlgorithm(algorithm)) {
    return policyError("signed algorithm is unsupported");
  }
  const keyid = parameters.keyid;
  if (typeof keyid !== "string" || keyid === "") {
    return policyError("keyid must be a non-empty string");
  }
  if (parameters.tag !== HTTP_MESSAGE_SIGNATURE_TAG) {
    return policyError(`tag must be '${HTTP_MESSAGE_SIGNATURE_TAG}'`);
  }
  const created = parameters.created;
  const expires = parameters.expires;
  if (typeof created !== "number" || typeof expires !== "number") {
    return policyError("created and expires must be integers");
  }
  if (created > expires)
    return policyError("created must not be after expires");
  if (!hasExactBareTarget(components)) {
    return policyError(
      "signature must cover bare @authority or bare @target-uri"
    );
  }
  assertNestedCoverage(request, components, cache);
  const agent = verifiedSignatureAgent(request, label, components, cache);
  return Object.freeze({ keyid, algorithm, signatureAgent: agent });
}

export function listSignatures(
  request: Request | RequestDescriptor
): readonly UntrustedWebBotSignatureInfo[] {
  const inputHeader = requestHeader(request, "signature-input");
  if (inputHeader === undefined) return Object.freeze([]);
  let dictionary: ReturnType<typeof parseDictionary>;
  try {
    dictionary = parseDictionary(inputHeader);
  } catch (error) {
    throw new SignatureError(
      SignatureErrorCode.MalformedField,
      "Malformed Signature-Input",
      error
    );
  }
  const entries: UntrustedWebBotSignatureInfo[] = [];
  for (const [label, member] of dictionary) {
    if (!isInnerList(member)) continue;
    if (member[1].get("tag") !== HTTP_MESSAGE_SIGNATURE_TAG) continue;
    const alg = member[1].get("alg");
    const keyid = member[1].get("keyid");
    entries.push(
      Object.freeze({
        label,
        algorithm: typeof alg === "string" ? alg : undefined,
        keyid: typeof keyid === "string" ? keyid : undefined,
      })
    );
  }
  return Object.freeze(entries);
}

function rankLabels(
  request: Request | RequestDescriptor,
  algorithms: readonly WebBotAlgorithm[],
  cache: VerifyCache
): readonly (readonly string[])[] | undefined {
  const inputHeader = requestHeader(request, "signature-input");
  // A dictionary without any comma has at most one member, so verifySignature can parse it directly.
  if (inputHeader === undefined || !inputHeader.includes(",")) return undefined;
  let dictionary: ReturnType<typeof parseDictionary>;
  try {
    dictionary = parseDictionary(inputHeader);
  } catch {
    return undefined;
  }
  cache.inputs = dictionary;

  let wbaCount = 0;
  const candidates: { readonly label: string; readonly rank?: number }[] = [];
  for (const [label, member] of dictionary) {
    if (!isInnerList(member)) continue;
    if (member[1].get("tag") !== HTTP_MESSAGE_SIGNATURE_TAG) continue;
    wbaCount += 1;
    const alg = member[1].get("alg");
    if (alg === undefined) {
      candidates.push({ label });
      continue;
    }
    if (typeof alg !== "string") {
      throw new SignatureError(
        SignatureErrorCode.MalformedField,
        "alg must be a string"
      );
    }
    const rank = isWebBotAlgorithm(alg) ? algorithms.indexOf(alg) : -1;
    if (rank !== -1) {
      candidates.push({ label, rank });
    }
  }

  if (wbaCount === 0) {
    if (dictionary.size <= 1) return undefined;
    return policyError("no web-bot-auth signature found");
  }
  if (candidates.length === 0) {
    return policyError("no signature matches allowed algorithms");
  }
  if (candidates.length === 1) {
    return [[candidates[0].label]];
  }

  const groups: string[][] = [];
  for (const candidate of candidates) {
    if (candidate.rank === undefined) {
      throw new SignatureError(
        SignatureErrorCode.LabelRequired,
        "An explicit label is required when multiple signatures include an unspecified algorithm"
      );
    }
    (groups[candidate.rank] ??= []).push(candidate.label);
  }
  const ranked = groups.filter((group) => group !== undefined);
  if (ranked[0].length > 1) {
    throw new SignatureError(
      SignatureErrorCode.LabelRequired,
      "An explicit label is required when multiple signatures share the highest-precedence algorithm"
    );
  }
  return ranked;
}

export async function verify<V extends WebBotVerifier>(
  request: Request | RequestDescriptor,
  options: VerifyOptions<V>
): Promise<VerifiedWebBotSignature<V>> {
  const algorithms = options.algorithms ?? DEFAULT_ALGORITHMS;
  const now = seconds(options.now ?? new Date(), "now");
  const cache: VerifyCache = {};
  if (options.label !== undefined) {
    return verifyLabel(request, options, algorithms, now, options.label, cache);
  }
  const groups = rankLabels(request, algorithms, cache);
  if (groups === undefined) {
    return verifyLabel(request, options, algorithms, now, undefined, cache);
  }
  if (groups.length === 1 && groups[0].length === 1) {
    return verifyLabel(request, options, algorithms, now, groups[0][0], cache);
  }
  let lastError: unknown;
  for (const group of groups) {
    if (group.length > 1) {
      throw new SignatureError(
        SignatureErrorCode.LabelRequired,
        "An explicit label is required when multiple signatures share an algorithm"
      );
    }
    const attempt = { unknownKey: false };
    try {
      return await verifyLabel(
        request,
        options,
        algorithms,
        now,
        group[0],
        cache,
        attempt
      );
    } catch (error) {
      if (!attempt.unknownKey) throw error;
      lastError = error;
    }
  }
  throw lastError;
}

async function verifyLabel<V extends WebBotVerifier>(
  request: Request | RequestDescriptor,
  options: VerifyOptions<V>,
  algorithms: readonly WebBotAlgorithm[],
  now: number,
  label: string | undefined,
  cache: VerifyCache,
  attempt: { unknownKey: boolean } = { unknownKey: false }
): Promise<VerifiedWebBotSignature<V>> {
  let selected: UntrustedWebBotSignatureCandidate | undefined;
  const requiredParameters =
    options.requiredParameters === undefined ||
    options.requiredParameters.length === 0
      ? DEFAULT_REQUIRED_PARAMETERS
      : [...DEFAULT_REQUIRED_PARAMETERS, ...options.requiredParameters];
  const verified = await verifySignature(request, {
    label,
    policy: {
      algorithms,
      requiredComponents: options.requiredComponents ?? EMPTY_COMPONENTS,
      requiredParameters,
      maxAge: options.maxAge ?? 86_400,
      clockSkew: options.clockSkew ?? 0,
      now,
    },
    async resolveVerifier(candidate) {
      const profile = profileCandidate(request, candidate, cache);
      selected = profile;
      const verifier = await options.resolver(profile);
      if (verifier === undefined) {
        attempt.unknownKey = true;
        throw new Error(`unknown key ${profile.keyid}`);
      }
      if (verifier.keyid !== profile.keyid) {
        return policyError(
          "resolved verifier keyid does not match signed keyid"
        );
      }
      return verifier;
    },
  });
  if (selected === undefined) {
    return policyError("signature candidate was not resolved");
  }
  const authenticatedCreated = verified.parameters.created;
  const authenticatedExpires = verified.parameters.expires;
  if (
    typeof authenticatedCreated !== "number" ||
    typeof authenticatedExpires !== "number"
  ) {
    return policyError("authenticated signature lacks timestamps");
  }
  const result: VerifiedWebBotSignature<V> = Object.freeze({
    ...verified,
    keyid: selected.keyid,
    created: new Date(authenticatedCreated * 1000),
    expires: new Date(authenticatedExpires * 1000),
    tag: HTTP_MESSAGE_SIGNATURE_TAG,
    nonce: verified.parameters.nonce,
    signatureAgent: selected.signatureAgent,
  });
  if (
    options.validate !== undefined &&
    (await options.validate(result)) === false
  ) {
    return policyError("signature rejected by profile validation");
  }
  return result;
}
