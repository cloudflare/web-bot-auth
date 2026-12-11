/// This script generates test vectors for https://datatracker.ietf.org/doc/draft-meunier-webbotauth-httpsig-directory/
/// and https://datatracker.ietf.org/doc/draft-meunier-webbotauth-registry/
/// The vectors are generated in JSON format
///
/// It takes one positional argument: [directory] which is where the vectors should be written in JSON

import type {
  RequestDescriptor,
  ResponseDescriptor,
  Signer,
} from "http-message-sig";
import type { WebBotJsonWebKey } from "../dist/index.mjs";

const { sign } = await import("../dist/index.mjs");

const { signerFromJWK } = await import("../dist/crypto.mjs");

const { appendSignature, component, createSignature } =
  await import("http-message-sig");

const crypto = await import("crypto");
const fs = await import("fs");
const path = await import("path");

const SIGNATURE_AGENT_HEADER = "https://signature-agent.test";
const ORIGIN_URL = "https://example.com/path/to/resource";

// Nonces are deterministic so vector updates are reproducible. The public seed
// is drand round 29865500 from:
// https://drand.cloudflare.com/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/29865500
// Each nonce is base64(sha512(<round>:<randomness>:<jwk.kty>:<signature label>)).
const DRAND_ROUND = 29865500;
const DRAND_RANDOMNESS =
  "4901231f69a4e411e699f96485790415e83c56d1a8ef81acdf1bbdd75f6a2332";

function nonceFor(jwk: WebBotJsonWebKey, label: string): string {
  return crypto
    .createHash("sha512")
    .update(`${DRAND_ROUND}:${DRAND_RANDOMNESS}:${jwk.kty}:${label}`)
    .digest("base64");
}

interface TestVector {
  key: WebBotJsonWebKey;
  target_url: string;
  created_ms: number;
  expires_ms: number;
  nonce: string;
  label: string;
  signature: string;
  signature_input: string;
  signature_agent?: string;
  signature_agent_key?: string;
}

interface DualSignatureMember {
  key: WebBotJsonWebKey;
  label: string;
  nonce: string;
  signature_agent_key?: string;
}

interface DualSignatureVector {
  name: string;
  target_url: string;
  created_ms: number;
  expires_ms: number;
  signatures: DualSignatureMember[];
  signature: string;
  signature_input: string;
  signature_agent?: string;
}

interface SignatureAgentVector {
  name: string;
  header: string;
  entries: {
    label: string;
    uri: string;
    type?: "cimd";
  }[];
}

interface RegistryVector {
  name: string;
  registry_txt: string;
  signature_agent_cards: string[];
}

interface SignatureAgentCardVector {
  name: string;
  url: string;
  card: unknown;
  valid: boolean;
  error?: string;
}

type DirectoryPublicKey =
  | {
      kty: "OKP";
      crv: "Ed25519";
      kid: string;
      x: string;
      use: "sig";
    }
  | {
      kty: "AKP";
      alg: "ML-DSA-44";
      kid: string;
      pub: string;
      use: "sig";
    };

interface DirectoryResponseVector {
  name: string;
  public_key?: DirectoryPublicKey;
  public_keys?: DirectoryPublicKey[];
  request: {
    method: "GET";
    target_url: string;
    headers: Record<string, string>;
  };
  response: {
    status: 200;
    headers: Record<string, string>;
    body: string;
  };
  signature_base?: string;
  signature_bases?: Record<string, string>;
}

async function generateTestVectors(
  jwk: WebBotJsonWebKey
): Promise<TestVector[]> {
  const now = new Date("2025-01-01T00:00:00Z");
  const created = now;
  // Use a far-future expiry so test vectors never expire during conformance testing.
  const expires = new Date(now.getTime() + 3_153_600_000_000);
  const signer = await signerFromJWK(jwk);

  const label = "sig1";
  const nonce = nonceFor(jwk, label);
  let request = new Request(ORIGIN_URL);
  const signedHeaders = await sign(request, {
    signer,
    created,
    expires,
    nonce,
    label,
  });

  const labelWithAgent = "sig2";
  const nonceWithAgent = nonceFor(jwk, labelWithAgent);
  const signatureAgentKey = "agent2";
  request = new Request(ORIGIN_URL, {
    headers: {
      "Signature-Agent": `${signatureAgentKey}="${SIGNATURE_AGENT_HEADER}"`,
    },
  });
  const signedHeadersWithAgent = await sign(request, {
    signer,
    created,
    expires,
    nonce: nonceWithAgent,
    label: labelWithAgent,
    signatureAgentKey,
  });

  return [
    {
      key: jwk,
      target_url: ORIGIN_URL,
      created_ms: created.getTime(),
      expires_ms: expires.getTime(),
      nonce,
      label,
      signature: signedHeaders.signature,
      signature_input: signedHeaders.signatureInput,
    },
    {
      key: jwk,
      target_url: ORIGIN_URL,
      created_ms: created.getTime(),
      expires_ms: expires.getTime(),
      nonce: nonceWithAgent,
      label: labelWithAgent,
      signature: signedHeadersWithAgent.signature,
      signature_input: signedHeadersWithAgent.signatureInput,
      signature_agent: request.headers.get("Signature-Agent") ?? undefined,
      signature_agent_key: signatureAgentKey,
    },
  ];
}

async function generateDualSignatureVectors(
  ed25519Jwk: WebBotJsonWebKey,
  mldsa44Jwk: WebBotJsonWebKey
): Promise<DualSignatureVector[]> {
  const created = new Date("2025-01-01T00:00:00Z");
  const expires = new Date(created.getTime() + 3_153_600_000_000);
  const [edSigner, pqSigner] = await Promise.all([
    signerFromJWK(ed25519Jwk),
    signerFromJWK(mldsa44Jwk),
  ]);

  const build = async (
    name: string,
    noncePrefix: string,
    signatureAgent?: string
  ): Promise<DualSignatureVector> => {
    const req = new Request(
      ORIGIN_URL,
      signatureAgent ? { headers: { "Signature-Agent": signatureAgent } } : {}
    );
    const edNonce = nonceFor(ed25519Jwk, `${noncePrefix}-sig1`);
    const pqNonce = nonceFor(mldsa44Jwk, `${noncePrefix}-sig2`);
    const headers = appendSignature(
      appendSignature(
        req.headers,
        await sign(req, {
          signer: edSigner,
          created,
          expires,
          nonce: edNonce,
          label: "sig1",
          ...(signatureAgent ? { signatureAgentKey: "sig1" } : {}),
        })
      ),
      await sign(req, {
        signer: pqSigner,
        created,
        expires,
        nonce: pqNonce,
        label: "sig2",
        ...(signatureAgent ? { signatureAgentKey: "sig2" } : {}),
      })
    );
    return {
      name,
      target_url: ORIGIN_URL,
      created_ms: created.getTime(),
      expires_ms: expires.getTime(),
      signatures: [
        {
          key: ed25519Jwk,
          label: "sig1",
          nonce: edNonce,
          ...(signatureAgent ? { signature_agent_key: "sig1" } : {}),
        },
        {
          key: mldsa44Jwk,
          label: "sig2",
          nonce: pqNonce,
          ...(signatureAgent ? { signature_agent_key: "sig2" } : {}),
        },
      ],
      signature: headers.get("signature") ?? "",
      signature_input: headers.get("signature-input") ?? "",
      ...(signatureAgent ? { signature_agent: signatureAgent } : {}),
    };
  };

  return [
    await build("ed25519-ml-dsa-44", "dual"),
    await build(
      "ed25519-ml-dsa-44-signature-agent",
      "dual-agent",
      `sig1="${SIGNATURE_AGENT_HEADER}", sig2="${SIGNATURE_AGENT_HEADER}"`
    ),
  ];
}

function toDirectoryPublicKey(
  jwk: WebBotJsonWebKey,
  kid: string
): DirectoryPublicKey {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519" && jwk.x) {
    return { kty: "OKP", crv: "Ed25519", kid, x: jwk.x, use: "sig" };
  }
  if (jwk.kty === "AKP" && jwk.alg === "ML-DSA-44" && jwk.pub) {
    return { kty: "AKP", alg: "ML-DSA-44", kid, pub: jwk.pub, use: "sig" };
  }
  throw new Error(
    "directory response vector requires Ed25519 or ML-DSA-44 JWKs"
  );
}

async function generateDirectoryResponseVector(
  name: string,
  jwks: readonly WebBotJsonWebKey[]
): Promise<DirectoryResponseVector> {
  const signers = await Promise.all(jwks.map((jwk) => signerFromJWK(jwk)));
  const publicKeys = jwks.map((jwk, i) =>
    toDirectoryPublicKey(jwk, signers[i].keyid)
  );
  const body = JSON.stringify({ keys: publicKeys });
  const contentDigest = `sha-256=:${crypto.createHash("sha256").update(body).digest("base64")}:`;
  const request = {
    kind: "request",
    method: "GET",
    targetUri:
      "https://signature-agent.test/.well-known/http-message-signatures-directory",
    fields: [
      {
        name: "accept",
        value: "application/http-message-signatures-directory+json",
      },
    ],
  } satisfies RequestDescriptor;
  const response = {
    kind: "response",
    status: 200,
    fields: [
      {
        name: "content-type",
        value: "application/http-message-signatures-directory+json",
      },
      { name: "content-digest", value: contentDigest },
    ],
    request,
  } satisfies ResponseDescriptor;

  let headers = new Headers();
  const signatureBases: Record<string, string> = {};
  for (const [index, signer] of signers.entries()) {
    const label = `binding${index}`;
    let signatureBase: string | undefined;
    const capturingSigner: Signer = {
      algorithm: signer.algorithm,
      async sign(data) {
        signatureBase = new TextDecoder().decode(data);
        return signer.sign(data);
      },
    };
    const signed = await createSignature(response, {
      label,
      signer: capturingSigner,
      components: [component("@authority", { req: true }), "content-digest"],
      parameters: {
        created: 1735689600,
        keyid: signer.keyid,
        alg: signer.algorithm,
        expires: 4889289600,
        tag: "http-message-signatures-directory",
      },
    });
    if (signatureBase === undefined) {
      throw new Error("directory response was not signed");
    }
    signatureBases[label] = signatureBase;
    headers = appendSignature(headers, signed);
  }

  const baseResult = {
    name,
    request: {
      method: "GET" as const,
      target_url: request.targetUri,
      headers: { accept: request.fields[0].value },
    },
    response: {
      status: 200 as const,
      headers: {
        "content-type": response.fields[0].value,
        "content-digest": response.fields[1].value,
        Signature: headers.get("signature") ?? "",
        "Signature-Input": headers.get("signature-input") ?? "",
      },
      body,
    },
  };

  if (publicKeys.length === 1) {
    return {
      ...baseResult,
      public_key: publicKeys[0],
      signature_base: signatureBases.binding0,
    };
  }
  return {
    ...baseResult,
    public_keys: publicKeys,
    signature_bases: signatureBases,
  };
}

const signatureAgentVectors: SignatureAgentVector[] = [
  {
    name: "origin-default",
    header: 'sig1="https://signature-agent.test"',
    entries: [{ label: "sig1", uri: "https://signature-agent.test" }],
  },
  {
    name: "directory-default",
    header:
      'sig1="https://signature-agent.test/.well-known/http-message-signatures-directory"',
    entries: [
      {
        label: "sig1",
        uri: "https://signature-agent.test/.well-known/http-message-signatures-directory",
      },
    ],
  },
  {
    name: "jwks-default",
    header: 'sig1="https://signature-agent.test/jwks.json"',
    entries: [
      {
        label: "sig1",
        uri: "https://signature-agent.test/jwks.json",
      },
    ],
  },
  {
    name: "cimd",
    header: 'sig1="https://signature-agent.test/card";type=cimd',
    entries: [
      {
        label: "sig1",
        uri: "https://signature-agent.test/card",
        type: "cimd",
      },
    ],
  },
];

const registryVectors: RegistryVector[] = [
  {
    name: "single-card",
    registry_txt: "https://example.com/bot\n",
    signature_agent_cards: ["https://example.com/bot"],
  },
  {
    name: "comments-and-blank-lines",
    registry_txt:
      "# bots\nhttps://bot1.example.com/card # primary\n\nhttps://bot2.example.com/card\n",
    signature_agent_cards: [
      "https://bot1.example.com/card",
      "https://bot2.example.com/card",
    ],
  },
];

const cardVectors: SignatureAgentCardVector[] = [
  {
    name: "jwks-uri-card",
    url: "https://example.com/bot",
    valid: true,
    card: {
      client_id: "https://example.com/bot",
      client_name: "Example Bot",
      contacts: ["mailto:bot-support@example.com"],
      jwks_uri:
        "https://example.com/.well-known/http-message-signatures-directory",
      web_bot_auth: {
        "expected-user-agent": "Mozilla/5.0 ExampleBot",
        "rfc9309-product-token": "ExampleBot",
        trigger: "fetcher",
        purpose: "tdm",
        ips_uri: "https://example.com/ips.json",
      },
    },
  },
  {
    name: "jwks-card",
    url: "https://example.com/bot",
    valid: true,
    card: {
      client_id: "https://example.com/bot",
      client_name: "Example Bot",
      jwks: {
        keys: [
          {
            kty: "OKP",
            crv: "Ed25519",
            x: "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs",
          },
        ],
      },
    },
  },
  {
    name: "jwks-and-jwks-uri",
    url: "https://example.com/bot",
    valid: false,
    error: "card must not contain both jwks and jwks_uri",
    card: {
      client_id: "https://example.com/bot",
      jwks_uri: "https://example.com/jwks.json",
      jwks: { keys: [] },
    },
  },
  {
    name: "client-id-mismatch",
    url: "https://example.com/bot",
    valid: false,
    error: "client_id must match the card URL",
    card: {
      client_id: "https://example.com/other",
      jwks_uri: "https://example.com/jwks.json",
    },
  },
  {
    name: "rfc9309-compliance-boolean",
    url: "https://example.com/bot",
    valid: true,
    card: {
      client_id: "https://example.com/bot",
      jwks_uri: "https://example.com/jwks.json",
      web_bot_auth: {
        "rfc9309-compliance": false,
      },
    },
  },
  {
    name: "rfc9309-compliance-array",
    url: "https://example.com/bot",
    valid: false,
    error: "rfc9309-compliance must be a boolean",
    card: {
      client_id: "https://example.com/bot",
      jwks_uri: "https://example.com/jwks.json",
      web_bot_auth: {
        "rfc9309-compliance": ["User-Agent", "Disallow"],
      },
    },
  },
  {
    name: "rfc9309-compliance-null",
    url: "https://example.com/bot",
    valid: false,
    error: "rfc9309-compliance must be a boolean",
    card: {
      client_id: "https://example.com/bot",
      jwks_uri: "https://example.com/jwks.json",
      web_bot_auth: {
        "rfc9309-compliance": null,
      },
    },
  },
];

const outputDirectory = process.argv[2];

if (!outputDirectory) {
  console.error("Please provide an output directory as the first argument.");
  process.exit(1);
}

const jwks = {
  ed25519: JSON.parse(
    await fs.promises.readFile(
      "../../examples/rfc9421-keys/ed25519.json",
      "utf8"
    )
  ),
  rsapss: JSON.parse(
    await fs.promises.readFile(
      "../../examples/rfc9421-keys/rsapss.json",
      "utf8"
    )
  ),
  mldsa44: JSON.parse(
    await fs.promises.readFile(
      "../../examples/rfc9421-keys/mldsa44.json",
      "utf8"
    )
  ),
};
const vectors = [
  ...(await generateTestVectors(jwks.rsapss)),
  ...(await generateTestVectors(jwks.ed25519)),
  ...(await generateTestVectors(jwks.mldsa44)),
];
const dualSignatureVectors = await generateDualSignatureVectors(
  jwks.ed25519,
  jwks.mldsa44
);
const directoryResponseVectors = [
  await generateDirectoryResponseVector("ed25519", [jwks.ed25519]),
  await generateDirectoryResponseVector("ml-dsa-44", [jwks.mldsa44]),
  await generateDirectoryResponseVector("ed25519-ml-dsa-44", [
    jwks.ed25519,
    jwks.mldsa44,
  ]),
];

for (const vector of vectors) {
  console.log(`Signature base

NOTE: '\\' line wrapping per RFC 8792
`);
  console.log(`"@authority": ${new URL(vector.target_url).host}`);
  if (vector.signature_agent) {
    const split = vector.signature_agent.split("=");
    console.log(`"signature-agent";key="${split[0]}": ${split[1]}`);
  }
  console.log(
    `"@signature-params": ${vector.signature_input.slice(`${vector.label}=`.length).replaceAll(";", "\\\n ;").replaceAll("\\\n ;key=", ";key=")}`
  );
  console.log("");

  console.log(`Signature headers

NOTE: '\\' line wrapping per RFC 8792
`);
  if (vector.signature_agent) {
    console.log(`Signature-Agent: ${vector.signature_agent}`);
  }
  console.log(
    `Signature-Input: ${vector.signature_input.replaceAll(";", "\\\n ;").replaceAll("\\\n ;key=", ";key=")}`
  );
  console.log(`Signature: ${vector.signature}`);
  console.log("");
}

await fs.promises.mkdir(outputDirectory, { recursive: true });

const writeVectors = (fileName: string, value: unknown) => {
  fs.writeFileSync(
    path.join(outputDirectory, fileName),
    `${JSON.stringify(value, null, 2)}\n`,
    "utf-8"
  );
};

writeVectors("web_bot_auth_architecture_v2.json", vectors);
writeVectors("web_bot_auth_dual_signature_v1.json", dualSignatureVectors);
writeVectors(
  "web_bot_auth_directory_response_v1.json",
  directoryResponseVectors
);
writeVectors("web_bot_auth_signature_agent_v2.json", signatureAgentVectors);
writeVectors("web_bot_auth_registry_v1.json", registryVectors);
writeVectors("web_bot_auth_signature_agent_card_v1.json", cardVectors);
