# webhook-signature-verify

[![CI](https://github.com/rahmatanik/webhook-signature-verify/actions/workflows/ci.yml/badge.svg)](https://github.com/rahmatanik/webhook-signature-verify/actions/workflows/ci.yml) ![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript&logoColor=white) ![Node](https://img.shields.io/badge/node-%3E%3D22.6-339933?logo=node.js&logoColor=white) ![Zero deps](https://img.shields.io/badge/dependencies-0-brightgreen) ![License](https://img.shields.io/badge/license-MIT-blue)

Timing-safe verification of incoming webhook signatures for the platforms that show up in almost every
automation project: **Stripe, GitHub, WooCommerce, Shopify**, plus a generic HMAC helper for anything else.

- Constant-time comparison (`crypto.timingSafeEqual`) that never throws on length mismatch
- Stripe replay protection with configurable timestamp tolerance and multiple `v1` signatures
- Structured result with a machine-readable `reason` for logging
- Zero runtime dependencies, fully typed

## Install

```bash
npm install webhook-signature-verify
```

## Usage

```ts
import { verifyStripe, verifyGitHub, verifyWooCommerce } from "webhook-signature-verify";

// Express — keep the RAW body, not the parsed JSON
app.post("/webhooks/woo", express.raw({ type: "*/*" }), (req, res) => {
  const result = verifyWooCommerce(req.body, req.header("x-wc-webhook-signature"), process.env.WOO_SECRET!);
  if (!result.valid) return res.status(401).json(result);
  // ...handle event
  res.sendStatus(200);
});
```

| Function | Header | Encoding |
|---|---|---|
| `verifyGitHub` | `X-Hub-Signature-256` (`sha256=` prefix) | hex |
| `verifyStripe` | `Stripe-Signature` (`t=…,v1=…`) | hex, `${t}.${body}` |
| `verifyWooCommerce` | `X-WC-Webhook-Signature` | base64 |
| `verifyShopify` | `X-Shopify-Hmac-Sha256` | base64 |
| `verifyHmac` | any | hex / base64, sha1/256/512 |

Possible `reason` values: `missing_signature`, `malformed_header`, `timestamp_out_of_tolerance`, `signature_mismatch`.

## Development

```bash
npm test        # node:test, runs TypeScript directly
npm run build   # emits dist/ with type declarations
```

## License

MIT © Rahmat Ullah
