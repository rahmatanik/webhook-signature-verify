import { createHmac, timingSafeEqual } from "node:crypto";

export type Algorithm = "sha1" | "sha256" | "sha512";
export type Encoding = "hex" | "base64";

export interface HmacOptions {
  payload: string | Uint8Array;
  signature: string;
  secret: string;
  algorithm?: Algorithm;
  encoding?: Encoding;
  /** Strip a prefix such as "sha256=" from the signature before comparing. */
  prefix?: string;
}

export interface VerifyResult {
  valid: boolean;
  reason?: "missing_signature" | "malformed_header" | "timestamp_out_of_tolerance" | "signature_mismatch";
}

/** Compute an HMAC digest for a payload. */
export function sign(payload: string | Uint8Array, secret: string, algorithm: Algorithm = "sha256", encoding: Encoding = "hex"): string {
  return createHmac(algorithm, secret).update(payload).digest(encoding);
}

/** Constant-time string comparison that never throws on length mismatch. */
export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ab.length !== bb.length) {
    // Compare against itself to keep timing roughly constant, then fail.
    timingSafeEqual(ab, ab);
    return false;
  }
  return timingSafeEqual(ab, bb);
}

/** Generic HMAC verification. */
export function verifyHmac(opts: HmacOptions): VerifyResult {
  const { payload, secret, algorithm = "sha256", encoding = "hex", prefix } = opts;
  let signature = (opts.signature ?? "").trim();
  if (!signature) return { valid: false, reason: "missing_signature" };
  if (prefix) {
    if (!signature.startsWith(prefix)) return { valid: false, reason: "malformed_header" };
    signature = signature.slice(prefix.length);
  }
  const expected = sign(payload, secret, algorithm, encoding);
  return safeEqual(expected, signature) ? { valid: true } : { valid: false, reason: "signature_mismatch" };
}

/** GitHub: `X-Hub-Signature-256: sha256=<hex>` */
export function verifyGitHub(payload: string | Uint8Array, header: string | undefined, secret: string): VerifyResult {
  return verifyHmac({ payload, signature: header ?? "", secret, prefix: "sha256=" });
}

/** WooCommerce: `X-WC-Webhook-Signature: <base64 HMAC-SHA256>` */
export function verifyWooCommerce(payload: string | Uint8Array, header: string | undefined, secret: string): VerifyResult {
  return verifyHmac({ payload, signature: header ?? "", secret, encoding: "base64" });
}

/** Shopify: `X-Shopify-Hmac-Sha256: <base64 HMAC-SHA256>` */
export function verifyShopify(payload: string | Uint8Array, header: string | undefined, secret: string): VerifyResult {
  return verifyHmac({ payload, signature: header ?? "", secret, encoding: "base64" });
}

export interface StripeOptions {
  /** Allowed clock skew in seconds (default 300). */
  toleranceSec?: number;
  /** Current unix time in seconds, injectable for tests. */
  now?: number;
}

/** Parse a `Stripe-Signature` header: `t=1700000000,v1=abc,v1=def,v0=...` */
export function parseStripeHeader(header: string): { timestamp: number; signatures: string[] } | null {
  let timestamp = NaN;
  const signatures: string[] = [];
  for (const part of header.split(",")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (key === "t") timestamp = Number(value);
    else if (key === "v1") signatures.push(value);
  }
  if (!Number.isFinite(timestamp) || signatures.length === 0) return null;
  return { timestamp, signatures };
}

/** Stripe: signed payload is `${t}.${rawBody}` with HMAC-SHA256 hex, checked against every v1 entry. */
export function verifyStripe(payload: string, header: string | undefined, secret: string, opts: StripeOptions = {}): VerifyResult {
  if (!header) return { valid: false, reason: "missing_signature" };
  const parsed = parseStripeHeader(header);
  if (!parsed) return { valid: false, reason: "malformed_header" };
  const tolerance = opts.toleranceSec ?? 300;
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  if (Math.abs(now - parsed.timestamp) > tolerance) return { valid: false, reason: "timestamp_out_of_tolerance" };
  const expected = sign(`${parsed.timestamp}.${payload}`, secret);
  const ok = parsed.signatures.some((s) => safeEqual(expected, s));
  return ok ? { valid: true } : { valid: false, reason: "signature_mismatch" };
}
