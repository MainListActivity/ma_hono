import { describe, expect, it } from "vitest";

import { createApp } from "../../src/app/app";
import type { RequestMetricSample } from "../../src/lib/request-metrics";

function fixture(requestMetrics?: { record(sample: RequestMetricSample): void }) {
  return createApp({
    adminBootstrapPasswordHash: "",
    adminWhitelist: [],
    managementApiToken: "",
    authDomain: "auth.example.test",
    oidcHost: "idp.example.test",
    requestMetrics,
    totpRepository: {
      create: async () => undefined,
      findByTenantAndUser: async () => null,
      updateLastUsedWindow: async () => undefined
    },
    mfaPasskeyChallengeRepository: {
      create: async () => undefined,
      consumeByChallengeHash: async () => null
    },
    totpEncryptionKey: new Uint8Array(32)
  });
}

describe("app smoke", () => {
  it("responds 404 for unknown routes", async () => {
    const app = fixture();

    const response = await app.request("http://localhost/unknown");

    expect(response.status).toBe(404);
    expect(response.headers.get("cache-control")).toBe("no-store");
  });

  it("records route templates rather than concrete paths when metrics are enabled", async () => {
    const samples: RequestMetricSample[] = [];
    const app = fixture({
      record(sample) {
        samples.push(sample);
      }
    });

    const response = await app.request("http://localhost/unknown?secret=must-not-be-recorded");

    expect(response.status).toBe(404);
    expect(samples).toEqual([{ route: "(unmatched)", method: "GET", status: 404 }]);
    expect(JSON.stringify(samples)).not.toContain("secret=must-not-be-recorded");
  });
});
