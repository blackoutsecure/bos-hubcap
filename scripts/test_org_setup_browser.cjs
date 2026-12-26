#!/usr/bin/env node

"use strict";

const origin = process.argv[2];

async function readJson(url, options) {
  const response = await fetch(url, options);
  const body = await response.json();
  if (!response.ok) {
    throw new Error(`${response.status}: ${body.error || JSON.stringify(body)}`);
  }
  return body;
}

async function main() {
  if (!/^https?:\/\/127\.0\.0\.1:\d+$/.test(origin || "")) {
    throw new Error("A loopback setup origin is required.");
  }

  const config = await readJson(`${origin}/setup-config`);
  const headers = {
    "Origin": origin,
    "X-Setup-Token": config.token,
    "Content-Type": "application/json",
  };

  const status = await readJson(`${origin}/api/status`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      organization: "fixture",
    }),
  });
  if (status.healthy !== false) {
    throw new Error("Initial setup status was not unconfigured.");
  }

  const configured = await readJson(`${origin}/api/configure`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      organization: "fixture",
      app_id: 12345,
      pem: "-----BEGIN RSA PRIVATE KEY-----\nfixture-memory-only\n-----END RSA PRIVATE KEY-----",
      consent: true,
    }),
  });
  if (configured.ok !== true) {
    throw new Error("Organization configuration did not succeed.");
  }

  const rerun = await readJson(`${origin}/api/rerun`, {
    method: "POST",
    headers,
    body: JSON.stringify({}),
  });
  if (rerun.ok !== true) {
    throw new Error("Failed-job rerun did not succeed.");
  }

  console.log("Browser setup fixture: consent, configure and rerun succeeded.");
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
});
