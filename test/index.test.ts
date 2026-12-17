import { test } from "node:test";
import assert from "node:assert/strict";
import { sign, safeEqual, verifyGitHub, verifyWooCommerce, verifyShopify, verifyStripe, parseStripeHeader, verifyHmac } from "../src/index.ts";

const secret = "whsec_test";
const body = JSON.stringify({ id: 42, event: "order.created" });

test("safeEqual handles different lengths", () => {
  assert.equal(safeEqual("abc", "abcd"), false);
  assert.equal(safeEqual("abc", "abc"), true);
});

test("GitHub signatures", () => {
  const header = "sha256=" + sign(body, secret);
  assert.deepEqual(verifyGitHub(body, header, secret), { valid: true });
  assert.equal(verifyGitHub(body, header, "wrong").reason, "signature_mismatch");
  assert.equal(verifyGitHub(body, sign(body, secret), secret).reason, "malformed_header");
  assert.equal(verifyGitHub(body, undefined, secret).reason, "missing_signature");
});

test("WooCommerce and Shopify use base64", () => {
  const header = sign(body, secret, "sha256", "base64");
  assert.equal(verifyWooCommerce(body, header, secret).valid, true);
  assert.equal(verifyShopify(body, header, secret).valid, true);
  assert.equal(verifyWooCommerce(body + " ", header, secret).valid, false);
});

test("Stripe header parsing and tolerance", () => {
  const t = 1_700_000_000;
  const v1 = sign(`${t}.${body}`, secret);
  const header = `t=${t},v1=deadbeef,v1=${v1},v0=ignored`;
  assert.deepEqual(parseStripeHeader(header)?.signatures, ["deadbeef", v1]);
  assert.equal(verifyStripe(body, header, secret, { now: t + 10 }).valid, true);
  assert.equal(verifyStripe(body, header, secret, { now: t + 1000 }).reason, "timestamp_out_of_tolerance");
  assert.equal(verifyStripe(body, "garbage", secret, { now: t }).reason, "malformed_header");
});

test("generic sha512 verification", () => {
  const sig = sign(body, secret, "sha512");
  assert.equal(verifyHmac({ payload: body, signature: sig, secret, algorithm: "sha512" }).valid, true);
});
