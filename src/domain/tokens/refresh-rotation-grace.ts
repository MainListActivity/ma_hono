import { encodeBase64Url } from "../../lib/base64url";
import type { OidcTokenSuccessResponse } from "../oidc/token-response";

const GRACE_KEY_DOMAIN = "ma-hono:refresh-grace:v1:";
const IV_BYTES = 12;

export interface RefreshGraceAadInput {
  id: string;
  tenantId: string;
  clientId: string;
  replacedByTokenId: string | null;
}

const decodeBase64Url = (value: string): Uint8Array<ArrayBuffer> | null => {
  if (!/^[A-Za-z0-9_-]+$/u.test(value)) {
    return null;
  }
  const padded = value.replaceAll("-", "+").replaceAll("_", "/")
    + "=".repeat((4 - (value.length % 4)) % 4);
  try {
    const binary = atob(padded);
    const bytes = new Uint8Array(new ArrayBuffer(binary.length));
    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }
    return bytes;
  } catch {
    return null;
  }
};

const deriveGraceKey = async (
  rawOldRefreshToken: string,
  usage: "encrypt" | "decrypt"
): Promise<CryptoKey> => {
  const material = new TextEncoder().encode(`${GRACE_KEY_DOMAIN}${rawOldRefreshToken}`);
  const digest = await crypto.subtle.digest("SHA-256", material);
  return await crypto.subtle.importKey(
    "raw",
    digest,
    { name: "AES-GCM", length: 256 },
    false,
    [usage]
  );
};

export const buildRefreshGraceAad = (input: RefreshGraceAadInput): string =>
  `${input.id}:${input.tenantId}:${input.clientId}:${input.replacedByTokenId ?? ""}`;

export const sealRotatedTokenResponse = async (
  rawOldRefreshToken: string,
  aad: string,
  response: OidcTokenSuccessResponse
): Promise<string> => {
  const key = await deriveGraceKey(rawOldRefreshToken, "encrypt");
  const iv = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(IV_BYTES)));
  const plaintext = new TextEncoder().encode(JSON.stringify(response));
  const additionalData = new TextEncoder().encode(aad);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData },
    key,
    plaintext
  );
  return `${encodeBase64Url(iv)}.${encodeBase64Url(ciphertext)}`;
};

export const unsealRotatedTokenResponse = async (
  rawOldRefreshToken: string,
  aad: string,
  sealed: string
): Promise<OidcTokenSuccessResponse | null> => {
  const parts = sealed.split(".");
  if (parts.length !== 2) {
    return null;
  }
  const [ivEncoded, cipherEncoded] = parts;
  if (!ivEncoded || !cipherEncoded) {
    return null;
  }
  const iv = decodeBase64Url(ivEncoded);
  const ciphertext = decodeBase64Url(cipherEncoded);
  if (iv === null || ciphertext === null || iv.byteLength !== IV_BYTES) {
    return null;
  }
  try {
    const key = await deriveGraceKey(rawOldRefreshToken, "decrypt");
    const additionalData = new TextEncoder().encode(aad);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData },
      key,
      ciphertext
    );
    const parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext)) as unknown;
    if (
      parsed === null ||
      typeof parsed !== "object" ||
      typeof (parsed as OidcTokenSuccessResponse).access_token !== "string" ||
      typeof (parsed as OidcTokenSuccessResponse).refresh_token !== "string" ||
      typeof (parsed as OidcTokenSuccessResponse).id_token !== "string" ||
      (parsed as OidcTokenSuccessResponse).token_type !== "Bearer" ||
      typeof (parsed as OidcTokenSuccessResponse).expires_in !== "number" ||
      typeof (parsed as OidcTokenSuccessResponse).scope !== "string"
    ) {
      return null;
    }
    return parsed as OidcTokenSuccessResponse;
  } catch {
    return null;
  }
};
