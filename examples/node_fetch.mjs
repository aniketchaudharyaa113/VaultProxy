#!/usr/bin/env node
/**
 * Minimal Node.js 18+ native fetch example routed through VaultProxy.
 *
 * Start VaultProxy first (synthetic demo upstream example):
 *   Terminal 1: python3 -m uvicorn demo.mock_upstream:app --port 8001
 *   Terminal 2: UPSTREAM_BASE_URL=http://127.0.0.1:8001 vaultproxy run --port 8000
 *
 * Environment variables:
 *   VAULTPROXY_URL   Default: http://127.0.0.1:8000
 *   VAULT_AUTH_TOKEN Optional in development; required in VAULT_PROFILE=production
 *   UPSTREAM_MODEL   Default: gpt-4o
 *
 * Run:
 *   node examples/node_fetch.mjs
 *
 * Uses synthetic / fake PII only.
 */

const baseUrl = (process.env.VAULTPROXY_URL || "http://127.0.0.1:8000").replace(/\/+$/, "");
const token = process.env.VAULT_AUTH_TOKEN || "";
const model = process.env.UPSTREAM_MODEL || "gpt-4o";

const headers = { "Content-Type": "application/json" };
if (token) {
  headers.Authorization = `Bearer ${token}`;
}

const payload = {
  model,
  messages: [
    {
      role: "user",
      content: "Synthetic KYC check: PAN ABCPB1234F, GSTIN 27AAPFU0939F1ZV, mobile 9876543210.",
    },
  ],
};

const res = await fetch(`${baseUrl}/v1/chat/completions`, {
  method: "POST",
  headers,
  body: JSON.stringify(payload),
});

console.log("HTTP status:", res.status);
console.log("X-Vault-Report:", res.headers.get("x-vault-report") || "(missing)");
const warning = res.headers.get("x-vault-warning");
if (warning) console.log("X-Vault-Warning:", warning);

const data = await res.json();
if (!res.ok) {
  console.error("Error body:", JSON.stringify(data, null, 2));
  process.exit(1);
}

console.log("Restored reply:", data.choices?.[0]?.message?.content ?? "");
