/**
 * Node example: activate and renew a machine that has no network, with a bundle
 * the customer carries over from the offline activation page.
 *
 *   1. On the offline machine: build a request (`.req` file / URL) and show it.
 *   2. On any connected device: open the page, paste or upload the request,
 *      download the `.tamga` bundle.
 *   3. On the offline machine: import the bundle, then verify at every start.
 *
 * The licence key is read from the environment (or the first line of stdin),
 * never from a literal. The trusted key set belongs in your build, not a file
 * the user can edit.
 *
 *   TAMGA_LICENSE_KEY=... node offline-activation.ts request
 *   TAMGA_LICENSE_KEY=... node offline-activation.ts import path/to/file.tamga
 *   TAMGA_LICENSE_KEY=... node offline-activation.ts verify
 */
import { readFileSync, writeFileSync } from "node:fs";

import { detectFingerprintSync, OfflineActivator, OfflineError, SigningKeySet } from "@tamga/sdk";

const licenseKey = process.env.TAMGA_LICENSE_KEY ?? readFileSync(0, "utf8").trim();

const accountId = process.env.TAMGA_ACCOUNT_ID ?? "00000000-0000-7000-8000-000000000001";

const activator = new OfflineActivator({
  accountId,
  productId: process.env.TAMGA_PRODUCT_ID ?? "00000000-0000-7000-8000-000000000002",
  licenseKey,
  // Compile the account's ML-DSA-87 public keys (GET /signing-keys, base64 SPKI) into the build.
  trustedKeys: SigningKeySet.fromPublicKeys((process.env.TAMGA_PUBLIC_KEYS ?? "").split(",").filter(Boolean)),
  fingerprint: detectFingerprintSync(accountId),
  pageBaseUrl: process.env.TAMGA_PAGE_BASE_URL ?? "https://console.example.com",
});

const [command, file] = process.argv.slice(2);

try {
  if (command === "request") {
    // Call status() at start-up first: a request that is already waiting is shown again, not remade.
    // STATE_TAMPERED means the record is damaged (or the licence key is wrong, which looks the same):
    // creating a new activation request is the recovery, it starts from an empty record.
    const status = await activator.status().catch((error: unknown) => {
      if (error instanceof OfflineError && error.code === "STATE_TAMPERED") return { state: "none" as const };
      throw error;
    });
    const request = status.state === "pending" ? await activator.pendingRequest() : await activator.createRequest("activate");
    writeFileSync(request.fileName, request.fileBytes);
    console.log(`Wrote ${request.fileName}. Or open: ${request.url ?? "(set pageBaseUrl to get a URL)"}`);
  } else if (command === "import" && file !== undefined) {
    const verified = await activator.importBundle(readFileSync(file, "utf8"));
    console.log(`Installed ${verified.bundle.kind} bundle ${verified.bundle.jti}, expires ${verified.bundle.expiresAt ?? "never"}`);
  } else if (command === "verify") {
    // STATE_TAMPERED here is recovered the same way: run `request` again.
    const verified = await activator.verifyInstalled();
    console.log(`License ${verified.license.license.id} is valid on this machine.`);
  } else {
    console.error("usage: offline-activation.ts request | import <file.tamga> | verify");
    process.exitCode = 2;
  }
} catch (error) {
  if (error instanceof OfflineError) {
    console.error(`${error.code ?? error.kind}: ${error.message}`);
    process.exitCode = 1;
  } else {
    throw error;
  }
}
