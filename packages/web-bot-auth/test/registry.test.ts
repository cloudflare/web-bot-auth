import { describe, expect, it } from "vitest";
import {
  parseRegistry,
  parseSignatureAgentCard,
  parseSignatureAgentHeader,
} from "../src/index";

import cardVectors from "./test_data/web_bot_auth_signature_agent_card_v1.json";
import registryVectors from "./test_data/web_bot_auth_registry_v1.json";
import signatureAgentVectors from "./test_data/web_bot_auth_signature_agent_v2.json";

describe.each(signatureAgentVectors)("Signature-Agent $name", (vector) => {
  it("parses the header", () => {
    const result = parseSignatureAgentHeader(vector.header);

    expect(result.kind).toBe("current");
    expect(result.entries).toEqual(vector.entries);
  });
});

describe("Signature-Agent invalid syntax", () => {
  it("ignores removed discovery types", () => {
    expect(
      parseSignatureAgentHeader(
        'a="https://example.com";type=directory, b="https://example.com";type=jwks_uri'
      ).entries
    ).toEqual([]);
  });

  it("rejects an empty header", () => {
    expect(() => parseSignatureAgentHeader("")).toThrow("must not be empty");
  });

  it.each([
    'sig1="https:signature-agent.test"',
    'sig1="https://\\\\signature-agent.test";type=cimd',
    '"https:///signature-agent.test"',
  ])("rejects an https member without an authority %s", (header) => {
    expect(() => parseSignatureAgentHeader(header)).toThrow(
      "Signature-Agent must name a host"
    );
  });

  it("accepts legacy string syntax with a warning", () => {
    expect(parseSignatureAgentHeader('"HTTPS://signature-agent.test"')).toEqual(
      {
        kind: "legacy",
        entries: [
          {
            label: "",
            uri: "HTTPS://signature-agent.test",
          },
        ],
      }
    );
  });
});

describe.each(registryVectors)("registry $name", (vector) => {
  it("parses the registry", () => {
    expect(
      parseRegistry(vector.registry_txt).map((entry) => entry.href)
    ).toEqual(vector.signature_agent_cards);
  });
});

describe("invalid registry", () => {
  it.each([
    ["http://example.com/bot\n", "registry entries must use https"],
    [
      'data:application/json,{"client_name":"Inline Bot"}\n',
      "inline signature agent cards are not supported",
    ],
  ])("rejects %s", (registry, error) => {
    expect(() => parseRegistry(registry)).toThrow(error);
  });
});

describe.each(cardVectors)("signature agent card $name", (vector) => {
  it("validates the card", () => {
    if (vector.valid) {
      expect(parseSignatureAgentCard(vector.card, vector.url)).toMatchObject(
        vector.card
      );
    } else {
      expect(() => parseSignatureAgentCard(vector.card, vector.url)).toThrow(
        vector.error
      );
    }
  });
});

describe("signature agent card key material", () => {
  it("requires key material", () => {
    expect(() =>
      parseSignatureAgentCard(
        { client_id: "https://example.com/bot" },
        "https://example.com/bot"
      )
    ).toThrow("either jwks or jwks_uri");
  });

  it("requires client_id when card URL is known", () => {
    expect(() =>
      parseSignatureAgentCard(
        { jwks_uri: "https://example.com/jwks.json" },
        "https://example.com/bot"
      )
    ).toThrow("client_id is required");
  });
});

describe("signature agent card URL hygiene", () => {
  const jwks_uri = "https://example.com/jwks.json";

  // URL parsing repairs these, so the raw string the card keeps is not a URL.
  // The Rust crate rejects all of them.
  it.each([
    ["jwks_uri", "https://example.com/has space"],
    ["jwks_uri", "https://exa\tmple.com/jwks.json"],
    ["jwks_uri", "https://example.com/a\nb"],
    ["jwks_uri", " https://example.com/jwks.json"],
    ["jwks_uri", "https://example.com/jwks.json "],
    ["jwks_uri", "https://example.com/ x"],
    ["jwks_uri", "https://example.com/\u0085x"],
    ["jwks_uri", "https:example.com/jwks.json"],
    ["jwks_uri", "https:///example.com/jwks.json"],
    ["jwks_uri", "https:\\\\example.com/jwks.json"],
    ["jwks_uri", "https://example.com:99999/jwks.json"],
    ["ips_uri", "https://example.com/has space"],
    ["ips_uri", "https:example.com/ips.json"],
    ["client_uri", "http://example.com/\tx"],
    ["client_uri", "http:///x"],
    ["logo_uri", "http:example.com/logo.png"],
    ["logo_uri", "data:text/plain,a b"],
    ["logo_uri", "data:"],
  ])("rejects %s %j", (field, uri) => {
    expect(() => parseSignatureAgentCard({ jwks_uri, [field]: uri })).toThrow(
      `${field} must use one of`
    );
  });

  it("rejects a client_id with whitespace even when it equals the card URL", () => {
    expect(() =>
      parseSignatureAgentCard(
        { client_id: "https://example.com/my bot", jwks_uri },
        "https://example.com/my bot"
      )
    ).toThrow("client_id must use one of");
  });

  it("checks web_bot_auth.ips_uri the same way", () => {
    expect(() =>
      parseSignatureAgentCard({
        jwks_uri,
        web_bot_auth: { ips_uri: "https:example.com/ips.json" },
      })
    ).toThrow("ips_uri must use one of");
  });

  it.each([
    "mailto:a b@example.com",
    " mailto:bot@example.com",
    "mailto:",
    "bot@example.com",
    "1x:abc",
  ])("rejects contact %j", (contact) => {
    expect(() =>
      parseSignatureAgentCard({ jwks_uri, contacts: [contact] })
    ).toThrow("contacts must be URIs");
  });

  it.each([
    ["jwks_uri", "HTTPS://example.com/jwks.json"],
    ["jwks_uri", "https://例え.jp/jwks.json"],
    ["jwks_uri", "https://[::1]/jwks.json"],
    ["client_uri", "HTTP://example.com"],
    ["logo_uri", "data:image/png;base64,AAAA"],
    ["logo_uri", "DATA:image/png;base64,AAAA"],
  ])("accepts %s %j and keeps it as written", (field, uri) => {
    const card = parseSignatureAgentCard({ jwks_uri, [field]: uri });
    expect(card[field as keyof typeof card]).toBe(uri);
  });

  it("accepts a mailto contact", () => {
    expect(
      parseSignatureAgentCard({
        jwks_uri,
        contacts: ["mailto:bot@example.com"],
      }).contacts
    ).toEqual(["mailto:bot@example.com"]);
  });
});
