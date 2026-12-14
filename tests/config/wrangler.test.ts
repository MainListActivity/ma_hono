import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

describe("wrangler deployment exposure", () => {
  it("keeps the ma-auth workers.dev public entry disabled", () => {
    const config = readFileSync("wrangler.jsonc", "utf8");
    expect(config).toMatch(/"workers_dev"\s*:\s*false/u);
  });
});
