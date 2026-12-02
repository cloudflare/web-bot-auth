import { readFile } from "node:fs/promises";
import {
  appendSignature,
  createSignatureSync,
  verifySignature,
} from "http-message-sig";
import { sign, verify } from "web-bot-auth";
import { signerFromJWK, verifierFromJWK } from "web-bot-auth/crypto";

const key = JSON.parse(
  await readFile(
    new URL("../examples/rfc9421-keys/ed25519.json", import.meta.url),
    "utf8"
  )
);
const mldsa44Key = JSON.parse(
  await readFile(
    new URL("../examples/rfc9421-keys/mldsa44.json", import.meta.url),
    "utf8"
  )
);

const request = {
  kind: "request",
  method: "POST",
  targetUri: "https://example.com/foo?param=Value&Pet=dog",
  requestTarget: "/foo?param=Value&Pet=dog",
  fields: [
    { name: "Host", value: "example.com" },
    { name: "Date", value: "Tue, 20 Apr 2021 02:07:55 GMT" },
    { name: "Content-Type", value: "application/json" },
    { name: "Content-Digest", value: "sha-256=:YWJjZA==:" },
    { name: "Content-Length", value: "18" },
  ],
};
const components = [
  "@method",
  "@authority",
  "@path",
  "content-digest",
  "content-length",
  "content-type",
];
const coreSignature = new Uint8Array([1, 2, 3]);
const coreSigner = {
  algorithm: "test-alg",
  sign() {
    return coreSignature;
  },
};
const coreVerifier = {
  algorithm: "test-alg",
  verify() {
    return true;
  },
};
const coreOptions = {
  components,
  parameters: { created: 1_618_884_475, alg: "test-alg", keyid: "key" },
  signer: coreSigner,
};
const coreFields = createSignatureSync(request, coreOptions);
const signedDescriptor = {
  ...request,
  fields: [
    ...request.fields,
    { name: "Signature", value: coreFields.signature },
    { name: "Signature-Input", value: coreFields.signatureInput },
  ],
};
const coreVerifyOptions = {
  policy: {
    algorithms: ["test-alg"],
    requiredComponents: components,
    requiredParameters: ["created", "keyid"],
    now: 1_618_884_500,
  },
  resolveVerifier: () => coreVerifier,
};

const signer = await signerFromJWK(key);
const verifier = await verifierFromJWK(key);
const created = new Date("2025-01-01T00:00:00Z");
const expires = new Date("2025-01-01T01:00:00Z");
const now = new Date("2025-01-01T00:30:00Z");
const webRequest = new Request("https://example.com/resource", {
  headers: {
    "content-type": "application/json",
    "signature-agent": 'sig1="https://example.com/agent"',
  },
});
const webOptions = {
  signer,
  created,
  expires,
  signatureAgentKey: "sig1",
  additionalComponents: ["content-type"],
};
const webFields = await sign(webRequest, webOptions);
const webHeaders = new Headers(webRequest.headers);
webHeaders.set("signature", webFields.signature);
webHeaders.set("signature-input", webFields.signatureInput);
const signedWebRequest = new Request(webRequest, { headers: webHeaders });
const webVerifyOptions = { now, resolver: () => verifier };

const pqSigner = await signerFromJWK(mldsa44Key);
const pqVerifier = await verifierFromJWK(mldsa44Key);
const pqOptions = {
  signer: pqSigner,
  created,
  expires,
  signatureAgentKey: "sig1",
  additionalComponents: ["content-type"],
};
const pqFields = await sign(webRequest, pqOptions);
const pqHeaders = new Headers(webRequest.headers);
pqHeaders.set("signature", pqFields.signature);
pqHeaders.set("signature-input", pqFields.signatureInput);
const signedPqRequest = new Request(webRequest, { headers: pqHeaders });
const pqVerifyOptions = { now, resolver: () => pqVerifier };

const dualBaseRequest = new Request("https://example.com/resource", {
  headers: {
    "content-type": "application/json",
    "signature-agent":
      'sig1="https://example.com/agent", sig2="https://example.com/agent"',
  },
});
const dualEdOptions = {
  signer,
  label: "sig1",
  created,
  expires,
  additionalComponents: ["content-type"],
};
const dualPqOptions = {
  signer: pqSigner,
  label: "sig2",
  created,
  expires,
  additionalComponents: ["content-type"],
};
const dualHeaders = appendSignature(
  appendSignature(
    dualBaseRequest.headers,
    await sign(dualBaseRequest, dualEdOptions)
  ),
  await sign(dualBaseRequest, dualPqOptions)
);
const signedDualRequest = new Request(dualBaseRequest, {
  headers: dualHeaders,
});
const dualVerifiers = new Map([
  [verifier.keyid, verifier],
  [pqVerifier.keyid, pqVerifier],
]);
const dualResolver = ({ keyid }) => dualVerifiers.get(keyid);

export const operations = Object.freeze({
  coreSign: () => createSignatureSync(request, coreOptions),
  coreVerify: () => verifySignature(signedDescriptor, coreVerifyOptions),
  sign: () => sign(webRequest, webOptions),
  verify: () => verify(signedWebRequest, webVerifyOptions),
  signerFromJWK: () => signerFromJWK(key),
  verifierFromJWK: () => verifierFromJWK(key),
  signMlDsa44: () => sign(webRequest, pqOptions),
  verifyMlDsa44: () => verify(signedPqRequest, pqVerifyOptions),
  signerFromJWKMlDsa44: () => signerFromJWK(mldsa44Key),
  verifierFromJWKMlDsa44: () => verifierFromJWK(mldsa44Key),
  signDual: async () => {
    const ed = await sign(dualBaseRequest, dualEdOptions);
    const pq = await sign(dualBaseRequest, dualPqOptions);
    return appendSignature(appendSignature(dualBaseRequest.headers, ed), pq);
  },
  verifyDual: async () => {
    await verify(signedDualRequest, {
      label: "sig1",
      now,
      resolver: dualResolver,
    });
    return verify(signedDualRequest, {
      label: "sig2",
      now,
      resolver: dualResolver,
    });
  },
});
