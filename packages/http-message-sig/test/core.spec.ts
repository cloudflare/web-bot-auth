import { describe, expect, it } from "vitest";
import {
  appendSignature,
  component,
  componentIdentity,
  createSignature,
  createSignatureSync,
  isSignatureError,
  SignatureErrorCode,
  Token,
  verifySignature,
  webcrypto,
  type RequestDescriptor,
  type SignatureComponent,
  type SignatureFields,
  type SignatureMessage,
  type Verifier,
  type VerificationPolicy,
} from "../src";

const request: RequestDescriptor = {
  kind: "request",
  method: "POST",
  targetUri: "https://example.com/foo?param=Value&Pet=dog",
  requestTarget: "/foo?param=Value&Pet=dog",
  fields: [
    { name: "Host", value: "example.com" },
    { name: "Date", value: "Tue, 20 Apr 2021 02:07:55 GMT" },
    { name: "Content-Type", value: "application/json" },
    {
      name: "Content-Digest",
      value: "sha-512=:U0dWc2JHOGdkMjl5YkdRPTo=: ",
    },
    { name: "Content-Length", value: "18" },
  ],
};

const permittedPolicy: VerificationPolicy = {
  algorithms: ["test-alg"],
  requiredComponents: [],
  requiredParameters: [],
  now: 1_618_884_500,
};

function descriptorWithSignature(
  message: RequestDescriptor,
  fields: SignatureFields
): RequestDescriptor {
  return {
    ...message,
    fields: [
      ...message.fields,
      { name: "Signature", value: fields.signature },
      { name: "Signature-Input", value: fields.signatureInput },
    ],
  };
}

function replacingFields(
  message: RequestDescriptor,
  signature: string,
  signatureInput: string
): RequestDescriptor {
  return {
    ...message,
    fields: [
      ...message.fields.filter(
        ({ name }) =>
          name.toLowerCase() !== "signature" &&
          name.toLowerCase() !== "signature-input"
      ),
      { name: "signature", value: signature },
      { name: "signature-input", value: signatureInput },
    ],
  };
}

async function signed(
  message: SignatureMessage = request,
  components: readonly SignatureComponent[] = [
    "@method",
    "@authority",
    "@path",
    "content-type",
  ]
): Promise<{
  readonly fields: SignatureFields;
  readonly base: Uint8Array;
}> {
  let base = new Uint8Array();
  const fields = await createSignature(message, {
    components,
    parameters: { created: 1_618_884_475, alg: "test-alg", keyid: "key" },
    signer: {
      algorithm: "test-alg",
      sign(data) {
        base = data.slice();
        return new Uint8Array([1, 2, 3]);
      },
    },
  });
  return { fields, base };
}

function verifierFor(expectedBase: Uint8Array): Verifier {
  return {
    algorithm: "test-alg",
    verify(data, signature) {
      expect(data).toEqual(expectedBase);
      expect(signature).toEqual(new Uint8Array([1, 2, 3]));
      return true;
    },
  };
}

describe("createSignature", () => {
  it("builds the applicable RFC 9421 Appendix B request base", async () => {
    let base = "";
    const fields = await createSignature(request, {
      label: "sig-b24",
      components: [
        "@method",
        "@authority",
        "@path",
        "content-digest",
        "content-length",
        "content-type",
      ],
      parameters: { created: 1_618_884_475, keyid: "test-key-rsa-pss" },
      signer: {
        algorithm: "rsa-pss-sha512",
        sign(data) {
          base = new TextDecoder().decode(data);
          return new Uint8Array([1, 2, 3]);
        },
      },
    });

    expect(base).toBe(
      [
        '"@method": POST',
        '"@authority": example.com',
        '"@path": /foo',
        '"content-digest": sha-512=:U0dWc2JHOGdkMjl5YkdRPTo=:',
        '"content-length": 18',
        '"content-type": application/json',
        '"@signature-params": ("@method" "@authority" "@path" "content-digest" "content-length" "content-type");created=1618884475;keyid="test-key-rsa-pss"',
      ].join("\n")
    );
    expect(fields).toEqual({
      signature: "sig-b24=:AQID:",
      signatureInput:
        'sig-b24=("@method" "@authority" "@path" "content-digest" "content-length" "content-type");created=1618884475;keyid="test-key-rsa-pss"',
    });
  });

  it("supports native Request observable values", async () => {
    const native = new Request("https://example.com/resource", {
      method: "PATCH",
      headers: { "x-empty": "" },
    });
    let base = "";
    await createSignature(native, {
      components: ["@method", "@target-uri", "x-empty"],
      parameters: {},
      signer: {
        algorithm: "test-alg",
        sign(data) {
          base = new TextDecoder().decode(data);
          return new Uint8Array();
        },
      },
    });
    expect(base).toBe(
      '"@method": PATCH\n"@target-uri": https://example.com/resource\n"x-empty": \n"@signature-params": ("@method" "@target-uri" "x-empty")'
    );
  });

  it("uses the last duplicate Structured Field member and parameter", async () => {
    let base = "";
    await createSignature(
      {
        ...request,
        fields: [
          ...request.fields,
          { name: "Example", value: "a=1, a=2, b=3;p=old;p=new" },
        ],
      },
      {
        components: [
          component("example", { key: "a" }),
          component("example", { key: "b" }),
        ],
        parameters: {},
        signer: {
          algorithm: "test-alg",
          sign(data) {
            base = new TextDecoder().decode(data);
            return new Uint8Array();
          },
        },
      }
    );

    expect(base).toBe(
      [
        '"example";key="a": 2',
        '"example";key="b": 3;p=new',
        '"@signature-params": ("example";key="a" "example";key="b")',
      ].join("\n")
    );
  });

  it.each(["a=@1, a=2", "a=1;p=@1;p=2", 'a=%"old", a=2'])(
    "rejects overwritten RFC 9651 syntax in %s",
    async (value) => {
      await expect(
        createSignature(
          {
            ...request,
            fields: [...request.fields, { name: "Example", value }],
          },
          {
            components: [component("example", { key: "a" })],
            parameters: {},
            signer: {
              algorithm: "test-alg",
              sign: () => new Uint8Array(),
            },
          }
        )
      ).rejects.toMatchObject({ code: SignatureErrorCode.UnsupportedFeature });
    }
  );

  it("does not confuse RFC 8941 strings and tokens with extensions", async () => {
    await expect(
      createSignature(
        {
          ...request,
          fields: [
            ...request.fields,
            { name: "Example", value: 'a="user@example.com", b=percent%token' },
          ],
        },
        {
          components: [
            component("example", { key: "a" }),
            component("example", { key: "b" }),
          ],
          parameters: {},
          signer: {
            algorithm: "test-alg",
            sign: () => new Uint8Array(),
          },
        }
      )
    ).resolves.toBeDefined();
  });

  it("preserves descriptor method case and uses ? for an absent query", async () => {
    let base = "";
    await createSignature(
      {
        kind: "request",
        method: "cUsToM",
        targetUri: "https://example.com/path",
        fields: [],
      },
      {
        components: ["@method", "@query", "@target-uri"],
        parameters: {},
        signer: {
          algorithm: "test-alg",
          sign(data) {
            base = new TextDecoder().decode(data);
            return new Uint8Array();
          },
        },
      }
    );
    expect(base).toContain('"@method": cUsToM');
    expect(base).toContain('"@query": ?');
    expect(base).toContain('"@target-uri": https://example.com/path');
  });

  it("preserves descriptor target URI and request target without normalization", async () => {
    let base = "";
    await createSignature(
      {
        kind: "request",
        method: "GET",
        targetUri: "https://example.com/a/../b/%7e?q=%2f",
        requestTarget: "/a/../b/%7e?q=%2f",
        fields: [],
      },
      {
        components: ["@target-uri", "@path", "@query", "@request-target"],
        parameters: {},
        signer: {
          algorithm: "test-alg",
          sign(data) {
            base = new TextDecoder().decode(data);
            return new Uint8Array();
          },
        },
      }
    );
    expect(base).toContain(
      '"@target-uri": https://example.com/a/../b/%7e?q=%2f'
    );
    expect(base).toContain('"@path": /a/../b/%7e');
    expect(base).toContain('"@query": ?q=%2f');
    expect(base).toContain('"@request-target": /a/../b/%7e?q=%2f');
  });

  it.each([
    ["?", "#"],
    ["?q=/part%23", "#frag"],
  ])("drops the Request fragment after %s", async (query, fragment) => {
    const targetUri = `https://example.com/path${query}`;
    const { base } = await signed(new Request(targetUri + fragment), [
      "@target-uri",
      "@path",
      "@query",
    ]);
    expect(new TextDecoder().decode(base)).toContain(
      `"@target-uri": ${targetUri}\n"@path": /path\n"@query": ${query}\n`
    );
  });

  it("derives a re-encoded @query-param value", async () => {
    const { base } = await signed(
      { ...request, targetUri: "https://example.com/path?a=1&b+c=x+y%21~*" },
      [component("@query-param", { name: "b%20c" })]
    );
    expect(new TextDecoder().decode(base)).toContain(
      '"@query-param";name="b%20c": x%20y%21~%2A\n'
    );
  });

  it.each([
    ["?b=1", SignatureErrorCode.MissingField],
    ["?a=1&%61=2", SignatureErrorCode.InvalidComponent],
  ])(
    "rejects a missing or repeated @query-param in %s",
    async (query, code) => {
      await expect(
        signed({ ...request, targetUri: `https://example.com/path${query}` }, [
          component("@query-param", { name: "a" }),
        ])
      ).rejects.toMatchObject({ code });
    }
  );

  it("rejects a bare fragment in a descriptor target URI", async () => {
    await expect(
      signed({ ...request, targetUri: "https://example.com/path#" }, ["@path"])
    ).rejects.toMatchObject({ code: SignatureErrorCode.InvalidComponent });
  });

  it("rejects @request-target when Fetch cannot provide it", async () => {
    await expect(
      createSignature(new Request("https://example.com/path"), {
        components: ["@request-target"],
        parameters: {},
        signer: { algorithm: "test-alg", sign: () => new Uint8Array() },
      })
    ).rejects.toMatchObject({ code: SignatureErrorCode.UnsupportedFeature });
  });

  it("rejects a covered non-ASCII field on a Fetch Request", async () => {
    const headers = new Headers();
    headers.append("x-agent", "caf\u00e9");
    await expect(
      signed(new Request("https://example.com/path", { headers }), [
        "@authority",
        "x-agent",
      ])
    ).rejects.toMatchObject({
      code: SignatureErrorCode.MalformedField,
      message: "Field x-agent is not ASCII field content",
    });
  });

  it("ignores non-ASCII content in fields the signature does not cover", async () => {
    const withAgent: RequestDescriptor = {
      ...request,
      fields: [
        ...request.fields,
        { name: "User-Agent", value: "Bot caf\u00e9" },
      ],
    };
    const { fields, base } = await signed(withAgent, ["@authority"]);
    await expect(
      verifySignature(descriptorWithSignature(withAgent, fields), {
        policy: permittedPolicy,
        resolveVerifier: () => verifierFor(base),
      })
    ).resolves.toMatchObject({ label: "sig1" });
    await expect(signed(withAgent, ["user-agent"])).rejects.toMatchObject({
      code: SignatureErrorCode.MalformedField,
    });
  });

  it.each([
    // RFC 9421, Section 2.1 example.
    ["Obsolete\r\n    line folding.", "Obsolete line folding."],
    // RFC 9112, Section 5.2: obs-fold = OWS CRLF RWS.
    ["foo \r\n bar", "foo bar"],
    ["foo\t\r\n\tbar", "foo bar"],
    [" \tfoo bar\t ", "foo bar"],
  ])("normalizes descriptor field %j to %j", async (value, expected) => {
    const { base } = await signed(
      { ...request, fields: [{ name: "x-test", value }] },
      ["x-test"]
    );
    expect(new TextDecoder().decode(base)).toContain(`"x-test": ${expected}\n`);
  });

  it.each([
    // A CRLF that is not followed by SP or HTAB is not obs-fold.
    "foo\r\n\r\n bar",
    "foo\r\nbar",
    // Only SP and HTAB are trimmed, as in the Rust crate.
    "foo\f",
    "\nfoo",
  ])("rejects descriptor field %j", async (value) => {
    await expect(
      signed({ ...request, fields: [{ name: "x-test", value }] }, ["x-test"])
    ).rejects.toMatchObject({ code: SignatureErrorCode.MalformedField });
  });

  it("rejects descriptor injection and invalid status values", async () => {
    await expect(
      createSignature(
        { ...request, fields: [{ name: "x", value: 'ok\n"@method": DELETE' }] },
        {
          components: ["x"],
          parameters: {},
          signer: { algorithm: "test-alg", sign: () => new Uint8Array() },
        }
      )
    ).rejects.toMatchObject({ code: SignatureErrorCode.MalformedField });

    await expect(
      createSignature(
        { kind: "response", status: 42, fields: [] },
        {
          components: ["@status"],
          parameters: {},
          signer: { algorithm: "test-alg", sign: () => new Uint8Array() },
        }
      )
    ).rejects.toMatchObject({ code: SignatureErrorCode.InvalidComponent });
  });

  it("distinguishes an empty field from a missing field", async () => {
    await expect(
      createSignature(request, {
        components: ["x-empty"],
        parameters: {},
        signer: { algorithm: "test-alg", sign: () => new Uint8Array() },
      })
    ).rejects.toMatchObject({ code: SignatureErrorCode.MissingField });

    let base = "not called";
    await createSignature(
      {
        ...request,
        fields: [...request.fields, { name: "x-empty", value: "" }],
      },
      {
        components: ["x-empty"],
        parameters: {},
        signer: {
          algorithm: "test-alg",
          sign(data) {
            base = new TextDecoder().decode(data);
            return new Uint8Array();
          },
        },
      }
    );
    expect(base).toContain('"x-empty": \n');
  });

  it("combines ordered field occurrences and selects an SF dictionary member", async () => {
    let base = "";
    await createSignature(
      {
        ...request,
        fields: [
          ...request.fields,
          { name: "x-list", value: "first" },
          { name: "X-List", value: "second" },
          { name: "example-dict", value: 'a=1, b=("x" 2);p' },
        ],
      },
      {
        components: ["x-list", component("example-dict", { key: "b" })],
        parameters: {},
        signer: {
          algorithm: "test-alg",
          sign(data) {
            base = new TextDecoder().decode(data);
            return new Uint8Array();
          },
        },
      }
    );
    expect(base).toContain('"x-list": first, second');
    expect(base).toContain('"example-dict";key="b": ("x" 2);p');
  });

  it("supports response and related request components", async () => {
    let base = "";
    await createSignature(
      {
        kind: "response",
        status: 201,
        fields: [{ name: "content-type", value: "text/plain" }],
        request,
      },
      {
        components: ["@status", component("@authority", { req: true })],
        parameters: {},
        signer: {
          algorithm: "test-alg",
          sign(data) {
            base = new TextDecoder().decode(data);
            return new Uint8Array();
          },
        },
      }
    );
    expect(base).toContain('"@status": 201');
    expect(base).toContain('"@authority";req: example.com');
  });

  it("provides the straightforward synchronous API", () => {
    const result = createSignatureSync(request, {
      components: ["@method"],
      parameters: { alg: "test-alg" },
      signer: { algorithm: "test-alg", sign: () => new Uint8Array([1]) },
    });
    expect(result.signature).toBe("sig1=:AQ==:");
  });

  it("binds a claimed algorithm to the signer", async () => {
    await expect(
      createSignature(request, {
        components: [],
        parameters: { alg: "other" },
        signer: { algorithm: "test-alg", sign: () => new Uint8Array() },
      })
    ).rejects.toMatchObject({ code: SignatureErrorCode.AlgorithmMismatch });
  });
});

describe("webcrypto", () => {
  it("creates algorithm-bound Ed25519 providers", async () => {
    const keys = await crypto.subtle.generateKey("Ed25519", true, [
      "sign",
      "verify",
    ]);
    const signer = webcrypto.signer(keys.privateKey);
    const verifier = webcrypto.verifier(keys.publicKey);
    const data = new Uint8Array([1, 2, 3]);
    const signature = await signer.sign(data);

    expect(signer.algorithm).toBe("ed25519");
    expect(verifier.algorithm).toBe("ed25519");
    await expect(verifier.verify(data, signature)).resolves.toBe(true);
  });
});

describe("component identities", () => {
  it("returns the exact serialized component identity", () => {
    expect(
      componentIdentity(component("Example", { key: "a", req: true }))
    ).toBe('"example";key="a";req');
  });

  it("rejects equivalent duplicates regardless of parameter order", async () => {
    await expect(
      createSignature(
        {
          kind: "response",
          status: 200,
          fields: [],
          request,
        },
        {
          components: [
            component("x", { key: "a", req: true }),
            component("X", { req: true, key: "a" }),
          ],
          parameters: {},
          signer: { algorithm: "test-alg", sign: () => new Uint8Array() },
        }
      )
    ).rejects.toMatchObject({ code: SignatureErrorCode.DuplicateComponent });
  });

  it("rejects component confusion and unsupported features", () => {
    for (const value of [
      () => component("@authority", { key: "host" }),
      () => component("@query-param"),
      () => component("@path", { name: "a" }),
    ]) {
      expect(value).toThrowError(
        expect.objectContaining({ code: SignatureErrorCode.InvalidComponent })
      );
    }
    for (const value of [
      () => component("x", { sf: true }),
      () => component("x", { bs: true }),
      () => component("x", { tr: true }),
      () => component("@unknown"),
    ]) {
      expect(value).toThrowError(
        expect.objectContaining({ code: SignatureErrorCode.UnsupportedFeature })
      );
    }
  });
});

describe("appendSignature", () => {
  it("clones and merges multiple signatures", async () => {
    const first = await signed();
    const second = await createSignature(request, {
      label: "sig2",
      components: ["@path"],
      parameters: {},
      signer: { algorithm: "test-alg", sign: () => new Uint8Array([4]) },
    });
    const original = new Headers({ untouched: "yes" });
    const once = appendSignature(original, first.fields);
    const twice = appendSignature(once, second);

    expect(original.has("signature")).toBe(false);
    expect(twice.get("signature")).toBe("sig1=:AQID:, sig2=:BA==:");
    expect(twice.get("signature-input")).toContain("sig1=");
    expect(twice.get("signature-input")).toContain("sig2=");
  });

  it("rejects duplicate labels", async () => {
    const value = await signed();
    const headers = appendSignature(new Headers(), value.fields);
    expect(() => appendSignature(headers, value.fields)).toThrowError(
      expect.objectContaining({ code: SignatureErrorCode.DuplicateLabel })
    );
  });

  it("is atomic when an existing dictionary is malformed", async () => {
    const value = await signed();
    const headers = new Headers({
      signature: "sig1=not-bytes",
      "signature-input": 'sig1=("@method")',
    });
    expect(() => appendSignature(headers, value.fields)).toThrowError(
      expect.objectContaining({ code: SignatureErrorCode.MalformedField })
    );
    expect(headers.get("signature")).toBe("sig1=not-bytes");
    expect(headers.get("signature-input")).toBe('sig1=("@method")');
  });
});

describe("verifySignature", () => {
  it("returns authenticated data and the selected verifier", async () => {
    const value = await signed();
    const verifier = verifierFor(value.base);
    const result = await verifySignature(
      descriptorWithSignature(request, value.fields),
      {
        policy: {
          ...permittedPolicy,
          requiredComponents: ["@method", "content-type"],
          requiredParameters: ["created", "keyid"],
          maxAge: 60,
        },
        resolveVerifier(untrustedCandidate, context) {
          expect(untrustedCandidate.label).toBe("sig1");
          expect(untrustedCandidate.algorithm).toBe("test-alg");
          expect(context).toEqual({ now: 1_618_884_500 });
          return verifier;
        },
      }
    );
    expect(result.verifier).toBe(verifier);
    expect(result.label).toBe("sig1");
    expect(result.algorithm).toBe("test-alg");
    expect(result.parameters.keyid).toBe("key");
    expect(result.signature).toEqual(new Uint8Array([1, 2, 3]));
    expect(Object.keys(result)).not.toContain("snapshot");
  });

  it("requires a label for multiple signatures", async () => {
    const first = await signed();
    const second = await createSignature(request, {
      label: "sig2",
      components: ["@path"],
      parameters: { alg: "test-alg" },
      signer: { algorithm: "test-alg", sign: () => new Uint8Array([4]) },
    });
    const headers = appendSignature(
      appendSignature(new Headers(), first.fields),
      second
    );
    const message = {
      ...request,
      fields: [
        ...request.fields,
        { name: "signature", value: headers.get("signature") ?? "" },
        {
          name: "signature-input",
          value: headers.get("signature-input") ?? "",
        },
      ],
    };
    await expect(
      verifySignature(message, {
        policy: permittedPolicy,
        resolveVerifier: () => verifierFor(first.base),
      })
    ).rejects.toMatchObject({ code: SignatureErrorCode.LabelRequired });
  });

  it("rejects mismatched label sets even with an explicit common label", async () => {
    const value = await signed();
    const message = replacingFields(
      descriptorWithSignature(request, value.fields),
      `${value.fields.signature}, extra=:BA==:`,
      value.fields.signatureInput
    );
    await expect(
      verifySignature(message, {
        policy: permittedPolicy,
        resolveVerifier: () => verifierFor(value.base),
      })
    ).rejects.toMatchObject({ code: SignatureErrorCode.LabelMismatch });

    await expect(
      verifySignature(message, {
        label: "sig1",
        policy: permittedPolicy,
        resolveVerifier: () => verifierFor(value.base),
      })
    ).rejects.toMatchObject({ code: SignatureErrorCode.LabelMismatch });
  });

  it("rejects non-lowercase parsed component identifiers", async () => {
    const value = await signed();
    await expect(
      verifySignature(
        replacingFields(
          descriptorWithSignature(request, value.fields),
          value.fields.signature,
          'sig1=("@METHOD");alg="test-alg"'
        ),
        {
          label: "sig1",
          policy: permittedPolicy,
          resolveVerifier: () => verifierFor(value.base),
        }
      )
    ).rejects.toMatchObject({ code: SignatureErrorCode.MalformedField });
  });

  it("strictly rejects duplicate labels, duplicate parameters, and RFC 9651 values", async () => {
    const value = await signed();
    const baseMessage = descriptorWithSignature(request, value.fields);
    for (const message of [
      replacingFields(
        baseMessage,
        "sig1=:AQID:, sig1=:BA==:",
        value.fields.signatureInput
      ),
      replacingFields(
        baseMessage,
        value.fields.signature,
        'sig1=("@method");created=1;created=2;alg="test-alg"'
      ),
      replacingFields(
        baseMessage,
        value.fields.signature,
        'sig1=("@method");created=1;x=@2;alg="test-alg"'
      ),
    ]) {
      await expect(
        verifySignature(message, {
          label: "sig1",
          policy: permittedPolicy,
          resolveVerifier: () => verifierFor(value.base),
        })
      ).rejects.toSatisfy(isSignatureError);
    }
  });

  it.each(["created", "expires"])(
    "rejects an SF Decimal %s at the signature parameter boundary",
    async (parameter) => {
      const fields = {
        signature: "sig1=:AQID:",
        signatureInput: `sig1=("@authority"); ${parameter}=1618884500.0`,
      };
      await expect(
        verifySignature(descriptorWithSignature(request, fields), {
          policy: permittedPolicy,
          resolveVerifier: () => {
            throw new Error("unexpected verifier resolution");
          },
        })
      ).rejects.toMatchObject({
        code: SignatureErrorCode.MalformedField,
        message: `${parameter} must be an integer`,
      });
      expect(() => appendSignature(new Headers(), fields)).toThrow(
        `${parameter} must be an integer`
      );
    }
  );

  it("does not treat quoted signature parameter content as a timestamp", async () => {
    const keyid = 'sample",);created=1.0;expires=2.0';
    const fields = await createSignature(request, {
      components: ["@authority"],
      parameters: { keyid, created: 1_618_884_475 },
      signer: { algorithm: "test-alg", sign: () => new Uint8Array([1]) },
    });
    await expect(
      verifySignature(descriptorWithSignature(request, fields), {
        policy: permittedPolicy,
        resolveVerifier: () => ({
          algorithm: "test-alg",
          verify: () => true,
        }),
      })
    ).resolves.toMatchObject({ parameters: { keyid, created: 1_618_884_475 } });
  });

  it("checks decimal timestamps only for the selected signature", async () => {
    const { fields, base } = await signed();
    const message = replacingFields(
      descriptorWithSignature(request, fields),
      `${fields.signature}, other=:AQID:`,
      `${fields.signatureInput}, other=("@authority");created=-1.0`
    );
    const options = {
      policy: permittedPolicy,
      resolveVerifier: () => verifierFor(base),
    };
    await expect(
      verifySignature(message, { ...options, label: "sig1" })
    ).resolves.toMatchObject({ label: "sig1" });
    await expect(
      verifySignature(message, { ...options, label: "other" })
    ).rejects.toMatchObject({ message: "created must be an integer" });
  });

  it("rejects malformed component parameters and equivalent parsed duplicates", async () => {
    const value = await signed();
    for (const signatureInput of [
      'sig1=("@authority";key="host");alg="test-alg"',
      'sig1=("@method";req=?0);alg="test-alg"',
      'sig1=("X";key="a";req "x";req;key="a");alg="test-alg"',
    ]) {
      await expect(
        verifySignature(
          replacingFields(
            descriptorWithSignature(request, value.fields),
            value.fields.signature,
            signatureInput
          ),
          {
            label: "sig1",
            policy: permittedPolicy,
            resolveVerifier: () => verifierFor(value.base),
          }
        )
      ).rejects.toSatisfy(isSignatureError);
    }
  });

  it("binds the claimed algorithm to the selected verifier", async () => {
    const value = await signed();
    await expect(
      verifySignature(descriptorWithSignature(request, value.fields), {
        policy: { ...permittedPolicy, algorithms: ["test-alg", "other"] },
        resolveVerifier: () => ({ algorithm: "other", verify: () => true }),
      })
    ).rejects.toMatchObject({ code: SignatureErrorCode.AlgorithmMismatch });
  });

  it("captures message data before awaiting the resolver", async () => {
    const mutableFields = request.fields.map(({ name, value }) => ({
      name,
      value,
    }));
    const mutableMessage: RequestDescriptor = {
      ...request,
      fields: mutableFields,
    };
    const value = await signed(mutableMessage);
    mutableFields.push(
      { name: "signature", value: value.fields.signature },
      { name: "signature-input", value: value.fields.signatureInput }
    );

    await expect(
      verifySignature(mutableMessage, {
        policy: permittedPolicy,
        async resolveVerifier() {
          mutableFields[2].value = "text/plain";
          await Promise.resolve();
          return verifierFor(value.base);
        },
      })
    ).resolves.toMatchObject({ label: "sig1" });
  });

  it("rejects a false verifier result and does not run validate", async () => {
    const value = await signed();
    let validated = false;
    await expect(
      verifySignature(descriptorWithSignature(request, value.fields), {
        policy: {
          ...permittedPolicy,
          validate() {
            validated = true;
          },
        },
        resolveVerifier: () => ({
          algorithm: "test-alg",
          verify: () => false,
        }),
      })
    ).rejects.toMatchObject({ code: SignatureErrorCode.VerificationFailed });
    expect(validated).toBe(false);
  });

  it("enforces timing and coverage before cryptography", async () => {
    const value = await signed();
    let resolved = false;
    await expect(
      verifySignature(descriptorWithSignature(request, value.fields), {
        policy: {
          algorithms: ["test-alg"],
          requiredComponents: ["@status"],
          requiredParameters: ["created"],
          maxAge: 1,
          now: 1_618_884_500,
        },
        resolveVerifier() {
          resolved = true;
          return verifierFor(value.base);
        },
      })
    ).rejects.toMatchObject({ code: SignatureErrorCode.PolicyViolation });
    expect(resolved).toBe(false);
  });

  it("runs custom policy validation only after cryptographic success", async () => {
    const value = await signed();
    const order: string[] = [];
    await expect(
      verifySignature(descriptorWithSignature(request, value.fields), {
        policy: {
          ...permittedPolicy,
          validate(authenticated) {
            order.push(`validate:${authenticated.label}`);
            return false;
          },
        },
        resolveVerifier: () => ({
          algorithm: "test-alg",
          verify() {
            order.push("verify");
            return true;
          },
        }),
      })
    ).rejects.toMatchObject({ code: SignatureErrorCode.PolicyViolation });
    expect(order).toEqual(["verify", "validate:sig1"]);
  });

  it("preserves unknown RFC 8941 signature metadata", async () => {
    const value = await createSignature(request, {
      components: ["@method"],
      parameters: {
        alg: "test-alg",
        extension: new Token("custom-token"),
        bytes: new Uint8Array([4, 5]).buffer,
      },
      signer: { algorithm: "test-alg", sign: () => new Uint8Array([1, 2, 3]) },
    });
    const result = await verifySignature(
      descriptorWithSignature(request, value),
      {
        policy: permittedPolicy,
        resolveVerifier: () => ({ algorithm: "test-alg", verify: () => true }),
      }
    );
    expect(String(result.parameters.extension)).toBe("custom-token");
    expect(result.parameters.bytes).toBeInstanceOf(ArrayBuffer);
  });

  // C2SP httpsig-pq@v1.0.1 deterministic ML-DSA-44 conformance vector
  it("verifies and round-trips ML-DSA-44 via WebCrypto", async () => {
    const pubB64 =
      "guWbbXQe/Y1a83/qIeU8MjIrRseICPuOyWzoGXk27Fia2lpk2uPxbEfh/iEmvY1z/LTtxSBFZS8zbgV04qa038ZokwE+QoBcISX0H4F9hEY3Oxg8SRtzrek0E+mBOc6R4ilBje5vodImgSMTMSXKuDz2PWqvrLY20AfLmMkLXZqVERYcW+S7iKyTP53cvtenYwealt3MGcZxLKRAMnCGBY3pRfj1xn6czY6OuMYNuJaW1rAeL2BeVpNA+XBA+HUHS1yTYOGw93ddFe9lw0RDex7Pw+tht/n31gggrR4D0kmE8L88Q5c2qWuQtxk9+cmHTm3u1WuG/vCRiubTA3DmY0pK1fO1etarscNRnZ06q5UfTgSQOMqR/PLXtqT9cZiN8GWQvum15uVuxXCubB4r7T3nz2ijyBPQfo+Ywd10QxI8dpGpsBd9SEslLo+esyFDt7+9t4c702PNC0121oI18PriNlKxjxshQljNnrXSZ4eCvhHrY5Le8B/mTwsb/LYPbBvktCecvkRxboTjhyq2anblDt5Hp55gn+0YRWUz7myuDjBD/+a2riHzOXCoLOtGvsfVTLAwLPYj/AIBbdVFrGq9MKldtcgiqTWhG6JWD/dxFrfUT4YIf2yWO9AbhkgkgPynKmV82sLda4L3JaABwSXVAB1vzDmxfQ17orBFxX2pK23G5EmrG8Ix/1O9NJ35LSxkZhUmNs+4zm9GRaChPbw04q//Gc9CPiE3xvv/BrRms5mIiRl7zT8o2mgNs/APM45mJrKClmYRQllKVwnKBj+njZkDv1CG2WeBv01COmic4P4EEraSmKO8I5sJ98gpTiA9jeBuvloLYdAInPyZui01GyQO4P3OETyAVqggBGIvajxWuio7eL+4XZmkX3AMb5XrfWtlfYCKUzhodcv7NM6M4LizEh0KZ8qSHsnVZxqwb5J9hb4oiR5/N7sgxjjtiBsbg/vJ1UmBZZR6hPjnLbLDTZ6PUMjeQNdoYGL0Cv4ESloaEtc4vhW/Aa2roIyoAM/kimrHYztNknxZK3nLQ9PXVp9Np1okp4VPUkOfHvy6Bk2WPQd8vdwrfE3xOPGrkhzdmlcsVEp3rIAW4s4Hem2A99CFSkbPePEEPG4uB3sVl73X+sr8+X7jFkiiy686eV73zQTrqL4OnrYJIkaZr6zLXHccvm1txmftmtS3WH3Ny0hGVjwxnu1femv2++2pZpZr67//WBksxPOG4xk6AA7xrHEAjRFA0b0g6AC3+WuZmaNCNMd8YdibEt/WHKg7uGWYetMf45cWxPxZmNl+jddlf1btTAfYZ+eXla3Tx/pg5fU2EWTXyTOVIRdRwAOpZHG7jFYCxRE2SWFFM2lwjLxzso69uABhM1zraUxo6TfOalw1x7S1NkTowesaJPlTMmr43N5hdbRyDD6qmcCSNNjDICvK/fv3ijSY0lueglt1Jf7O1fi9/s0CNGf8E/pQohdb/pzGhSlJRo73hC/wTmLEjFukAYNdNeJO8Fxge7j6rLHIOu22q8lK0DSsWqXXeFYt5mKmdTOFHN6soJQ7Uk43HgwoMreCn6xJQhl87CZu4SUzr5XztrsOV/YF5u5IYY8cDneoZW+0ldE+/8bvI8gi352YmfL9ZY5TacDexbl0S+hGbR7IPHh6av0N+odj2uBNt4Cjb3Mt3aYwQi2Yh9vD+CaGcz5AO67GAf7pIpS8naBrzQeNjdOYLxu6VcXT4zLO9Gu1Uv+RvkLPaalcAQ==";
    const pubB64Url = pubB64
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replace(/=+$/, "");
    const vecSig =
      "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";
    const vecJwk: JsonWebKey & { pub: string } = {
      kty: "AKP",
      alg: "ML-DSA-44",
      pub: pubB64Url,
    };
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      vecJwk,
      { name: "ML-DSA-44" },
      false,
      ["verify"]
    );
    const vecRequest: RequestDescriptor = {
      kind: "request",
      method: "GET",
      targetUri: "https://example.com/foo?param=Value&Pet=dog",
      fields: [
        { name: "host", value: "example.com" },
        { name: "date", value: "Mon, 06 Jul 2026 20:00:00 GMT" },
        { name: "Signature", value: `sig1=:${vecSig}:` },
        {
          name: "Signature-Input",
          value:
            'sig1=("@method" "@target-uri" "host" "date");created=1783368000;keyid="test-key-mldsa44";alg="ml-dsa-44"',
        },
      ],
    };
    const verified = await verifySignature(vecRequest, {
      policy: {
        algorithms: ["ml-dsa-44"],
        requiredComponents: ["@method", "@target-uri", "host", "date"],
        requiredParameters: ["created", "keyid", "alg"],
        now: 1_783_368_000,
      },
      resolveVerifier: () => webcrypto.verifier(publicKey),
    });
    expect(verified.algorithm).toBe("ml-dsa-44");
    expect(verified.signature.byteLength).toBe(2420);

    const keyPair = await crypto.subtle.generateKey(
      { name: "ML-DSA-44" },
      false,
      ["sign", "verify"]
    );
    if (!("privateKey" in keyPair)) {
      throw new Error("expected ML-DSA-44 key pair");
    }
    const fields = await createSignature(request, {
      components: ["@method", "@authority"],
      parameters: { created: 1_618_884_475, alg: "ml-dsa-44", keyid: "k1" },
      signer: webcrypto.signer(keyPair.privateKey),
    });
    const roundTrip = await verifySignature(
      descriptorWithSignature(request, fields),
      {
        policy: { ...permittedPolicy, algorithms: ["ml-dsa-44"] },
        resolveVerifier: () => webcrypto.verifier(keyPair.publicKey),
      }
    );
    expect(roundTrip.algorithm).toBe("ml-dsa-44");
    expect(roundTrip.signature.byteLength).toBe(2420);
  });

  it("encodes identical signature bytes when Uint8Array.prototype.toBase64 is unavailable", () => {
    const sigBytes = new Uint8Array([0xfb, 0xff, 0xfe, 0x01, 0x02]);
    const options = {
      components: ["@authority"],
      parameters: { created: 1_618_884_475, alg: "test-alg", keyid: "k1" },
      signer: { algorithm: "test-alg", sign: () => sigBytes },
    };
    const expected = createSignatureSync(request, options);
    const descriptor = Object.getOwnPropertyDescriptor(
      Uint8Array.prototype,
      "toBase64"
    );
    Object.defineProperty(Uint8Array.prototype, "toBase64", {
      value: undefined,
      configurable: true,
      writable: true,
    });
    try {
      expect(createSignatureSync(request, options)).toEqual(expected);
    } finally {
      if (descriptor !== undefined) {
        Object.defineProperty(Uint8Array.prototype, "toBase64", descriptor);
      } else {
        Reflect.deleteProperty(Uint8Array.prototype, "toBase64");
      }
    }
  });
});
