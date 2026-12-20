import {
  HTTP_MESSAGE_SIGNATURES_DIRECTORY,
  jwkToKeyID,
  signSync,
  type WebBotSignerSync,
} from "web-bot-auth";
import _sodium from "libsodium-wrappers";
import jwk from "../../rfc9421-keys/ed25519.json" with { type: "json" };

function base64Url(buffer: ArrayBuffer): string {
  return btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

const MAX_AGE_IN_MS = 1000 * 60 * 60; // 1 hour
// The Signature-Agent member is the URL of the key directory itself.
const SIGNATURE_AGENT = `https://http-message-signatures-example.research.cloudflare.com${HTTP_MESSAGE_SIGNATURES_DIRECTORY}`;

class Ed25519Signer implements WebBotSignerSync {
  public readonly algorithm = "ed25519";
  public readonly keyid: string;
  private privateKey: Uint8Array<ArrayBuffer>;

  constructor(jwk: JsonWebKey, keyid: string) {
    this.keyid = keyid;
    const sodium = _sodium;
    if (jwk.d === undefined || jwk.x === undefined) {
      throw new Error("Ed25519 JWK must contain d and x");
    }

    // Base64URL decode helper
    const base64urlDecode = (str: string) =>
      sodium.from_base64(str, sodium.base64_variants.URLSAFE_NO_PADDING);

    // Decode keys
    const privateKey = base64urlDecode(jwk.d); // 32 bytes
    const publicKey = base64urlDecode(jwk.x); // 32 bytes

    // Build the full 64-byte secret key: privateKey || publicKey
    const fullSecretKey = new Uint8Array(64);
    fullSecretKey.set(privateKey);
    fullSecretKey.set(publicKey, 32);

    this.privateKey = fullSecretKey;
  }

  sign(data: Uint8Array): Uint8Array {
    const sodium = _sodium;
    const signedMessage = sodium.crypto_sign(data, this.privateKey);
    return signedMessage.slice(0, sodium.crypto_sign_BYTES);
  }
}

// Service workers do not allow top-level await, and Chrome dispatches events
// once the script has run, so listeners must be registered synchronously.
// libsodium only becomes usable after an asynchronous WebAssembly setup.
// The signer is therefore created in the background, and the listener signs
// once it is ready.
let signer: Ed25519Signer | undefined;
const signerReady = (async () => {
  await _sodium.ready;
  const keyid = await jwkToKeyID(
    jwk,
    (value) => crypto.subtle.digest("SHA-256", value),
    base64Url
  );
  signer = new Ed25519Signer(jwk, keyid);
})();
signerReady.catch((error) => {
  console.error("Failed to set up the request signer", error);
});

chrome.webRequest.onBeforeSendHeaders.addListener(
  function (details) {
    // A blocking listener must answer synchronously. Until the signer is
    // ready, which can happen on the request that wakes the service worker,
    // the request goes out unchanged.
    if (signer === undefined) {
      console.warn(`Signer not ready, sending ${details.url} unsigned`);
      return {};
    }

    details.requestHeaders?.push({
      name: "Signature-Agent",
      value: `sig1="${SIGNATURE_AGENT}"`,
    });

    const headers = new Headers();
    for (const header of details.requestHeaders ?? []) {
      if (header.value !== undefined) headers.append(header.name, header.value);
    }
    const request = new Request(details.url, {
      method: details.method,
      headers,
    });
    const now = new Date();
    const signature = signSync(request, {
      signer,
      created: now,
      expires: new Date(now.getTime() + MAX_AGE_IN_MS),
    });

    details.requestHeaders?.push({
      name: "Signature",
      value: signature.signature,
    });
    details.requestHeaders?.push({
      name: "Signature-Input",
      value: signature.signatureInput,
    });

    return { requestHeaders: details.requestHeaders };
  },
  { urls: ["<all_urls>"] },
  ["blocking", "requestHeaders"]
);

chrome.runtime.onStartup.addListener(() => {
  console.log(`onStartup()`);
});
