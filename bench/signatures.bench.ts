import { describe, test } from "vite-plus/test";
import { operations } from "./fixtures.mjs";

const options = {
  time: 2_000,
  warmupTime: 1_000,
};

describe("HTTP message signatures", () => {
  test("core without crypto", async ({ bench }) => {
    await bench.compare(
      bench("core sign without crypto", operations.coreSign),
      bench("core verify without crypto", operations.coreVerify),
      options
    );
  });
});

describe("Web Bot Auth", () => {
  test("Ed25519", async ({ bench }) => {
    await bench.compare(
      bench("sign Ed25519", operations.sign),
      bench("verify Ed25519", operations.verify),
      bench("create Ed25519 signer", operations.signerFromJWK),
      bench("create Ed25519 verifier", operations.verifierFromJWK),
      options
    );
  });

  test("ML-DSA-44", async ({ bench }) => {
    await bench.compare(
      bench("sign ML-DSA-44", operations.signMlDsa44),
      bench("verify ML-DSA-44", operations.verifyMlDsa44),
      bench("create ML-DSA-44 signer", operations.signerFromJWKMlDsa44),
      bench("create ML-DSA-44 verifier", operations.verifierFromJWKMlDsa44),
      options
    );
  });

  test("Dual Ed25519 + ML-DSA-44", async ({ bench }) => {
    await bench.compare(
      bench("sign dual (Ed25519 + ML-DSA-44)", operations.signDual),
      bench(
        "verify both signatures (Ed25519 + ML-DSA-44)",
        operations.verifyDual
      ),
      options
    );
  });
});
