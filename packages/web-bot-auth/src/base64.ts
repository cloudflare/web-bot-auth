type Base64Uint8Array = Uint8Array & {
  toBase64?: (options?: {
    alphabet?: "base64" | "base64url";
    omitPadding?: boolean;
  }) => string;
};

export function base64(bytes: Uint8Array): string {
  const value = bytes as Base64Uint8Array;
  if (typeof value.toBase64 === "function") return value.toBase64();
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64Url(bytes: Uint8Array): string {
  const value = bytes as Base64Uint8Array;
  if (typeof value.toBase64 === "function") {
    return value.toBase64({ alphabet: "base64url", omitPadding: true });
  }
  return base64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function decodeBase64(value: string): Uint8Array | undefined {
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
