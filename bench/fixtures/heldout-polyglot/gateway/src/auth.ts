import crypto from "node:crypto";

export interface Session {
  userId: string;
  tenantId: string;
}

function b64urlDecode(part: string): Buffer {
  return Buffer.from(part, "base64url");
}

function timingSafeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) {
    return false;
  }
  return crypto.timingSafeEqual(ab, bb);
}

/**
 * Verifies a compact HS256 JWT and returns its session. Only HS256 is accepted;
 * the algorithm in the header is checked against that before the signature is
 * verified, so "alg": "none" and asymmetric-confusion tokens are rejected.
 */
export function verifyToken(token: string, secret: string, now: number = Date.now()): Session {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new Error("malformed token");
  }
  const [headerB64, payloadB64, signatureB64] = parts;

  const header = JSON.parse(b64urlDecode(headerB64).toString("utf8")) as { alg?: string; typ?: string };
  if (header.alg !== "HS256") {
    throw new Error("unexpected token algorithm");
  }

  const expected = crypto
    .createHmac("sha256", secret)
    .update(`${headerB64}.${payloadB64}`)
    .digest("base64url");
  if (!timingSafeEqual(signatureB64, expected)) {
    throw new Error("bad signature");
  }

  const payload = JSON.parse(b64urlDecode(payloadB64).toString("utf8")) as {
    sub?: string;
    tid?: string;
    exp?: number;
  };
  if (!payload.sub || !payload.tid) {
    throw new Error("missing claims");
  }
  if (typeof payload.exp !== "number" || payload.exp * 1000 <= now) {
    throw new Error("token expired");
  }
  return { userId: payload.sub, tenantId: payload.tid };
}
