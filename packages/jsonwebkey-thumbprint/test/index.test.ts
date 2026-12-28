import { describe, it, expect } from "vite-plus/test";
import { jwkThumbprint, jwkThumbprintPreCompute } from "../src";
import vectors from "./fixtures/vectors.json";

const hex_decode = (s: string) =>
  Uint8Array.from(s.match(/.{1,2}/g)!.map((b) => Number.parseInt(b, 16)));

const u8ToB64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));

const b64ToB64URL = (s: string) => s.replace(/\+/g, "-").replace(/\//g, "_");

const b64ToB64NoPadding = (s: string) => s.replace(/=/g, "");

const tests = vectors.map((v) => ({
  ...v,
  jwk: JSON.parse(v.jwk) as JsonWebKey,
  precompute: hex_decode(v.precompute),
  sha256: hex_decode(v.sha256),
}));

// Tests for parsing
describe("Parsing", () => {
  const hash = (b: BufferSource) => crypto.subtle.digest("SHA-256", b);
  const decode = (u: ArrayBuffer) =>
    b64ToB64URL(b64ToB64NoPadding(u8ToB64(new Uint8Array(u))));

  tests.forEach(({ name, jwk: input, thumbprint: expected }) => {
    it(`should correctly compute thumbprint for ${name}`, async () => {
      const result = await jwkThumbprint(input, hash, decode);
      expect(result).toBe(expected);
    });
  });

  // RFC 9964 Appendix A.1 Figure 3 (ML-DSA-44)
  it("should correctly compute thumbprint for AKP ML-DSA-44", async () => {
    const jwk = {
      kty: "AKP",
      alg: "ML-DSA-44",
      pub: "unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ",
    };
    const result = await jwkThumbprint(jwk, hash, decode);
    expect(result).toBe("T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o");
  });

  it("rejects AKP JWK missing alg or pub", async () => {
    await expect(
      jwkThumbprint({ kty: "AKP", alg: "ML-DSA-44" }, hash, decode)
    ).rejects.toThrow("AKP JWK requires alg and pub");
    await expect(
      jwkThumbprint({ kty: "AKP", pub: "abc" }, hash, decode)
    ).rejects.toThrow("AKP JWK requires alg and pub");
  });

  it("rejects EC, OKP, and RSA JWKs with missing or non-string required members", () => {
    expect(() =>
      jwkThumbprintPreCompute({ kty: "EC", crv: "P-256", x: "a" })
    ).toThrow("EC JWK requires crv, x, and y");
    expect(() =>
      jwkThumbprintPreCompute({ kty: "OKP", crv: "Ed25519" })
    ).toThrow("OKP JWK requires crv and x");
    expect(() => jwkThumbprintPreCompute({ kty: "RSA", e: "AQAB" })).toThrow(
      "RSA JWK requires e and n"
    );
  });

  it("JSON-escapes quotes and backslashes in JWK member values", () => {
    const bytes = jwkThumbprintPreCompute({
      kty: "OKP",
      crv: 'Ed25519","x":"injected',
      x: 'val\\ue"1',
    });
    const parsed = JSON.parse(new TextDecoder().decode(bytes));
    expect(parsed).toEqual({
      crv: 'Ed25519","x":"injected',
      kty: "OKP",
      x: 'val\\ue"1',
    });
  });
});
