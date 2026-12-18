import { describe, expect, it } from "vitest";
import { detectInput, parseTargets } from "../lib/detect";
import { expandCidr, expandTargets } from "../server/targets";

describe("detectInput", () => {
  it.each([
    ["https://example.com/path", "url"],
    ["example.com", "domain"],
    ["example.com.", "domain"],
    ["api.eu.example.com", "subdomain"],
    ["45.33.32.156", "ip"],
    ["45.33.32.0/28", "cidr"],
    ["999.1.1.1", "invalid"],
    ["10.0.0.0/33", "invalid"],
    ["a@b.co", "email"],
    ["d41d8cd98f00b204e9800998ecf8427e", "hash"],
    ["not a target", "invalid"],
    ["-bad-.com", "invalid"],
    ["   ", "empty"],
  ])("%s → %s", (input, type) => {
    expect(detectInput(input)).toBe(type);
  });

  it("parseTargets splits on newlines, commas and semicolons and labels each entry", () => {
    const out = parseTargets("example.com, 1.2.3.4\nnope!!;10.0.0.0/30");
    expect(out.map((t) => [t.raw, t.type, t.valid])).toEqual([
      ["example.com", "domain", true],
      ["1.2.3.4", "ip", true],
      ["nope!!", "invalid", false],
      ["10.0.0.0/30", "cidr", true],
    ]);
  });
});

describe("expandCidr", () => {
  it("drops network and broadcast addresses", () => {
    expect(expandCidr("192.0.2.0/30")).toEqual(["192.0.2.1", "192.0.2.2"]);
    expect(expandCidr("192.0.2.0/24")).toHaveLength(254);
  });

  it("expands from the block's network address when given a host inside it", () => {
    // 192.0.2.77/30 is the block .76–.79
    expect(expandCidr("192.0.2.77/30")).toEqual(["192.0.2.77", "192.0.2.78"]);
  });

  it("keeps both addresses of a /31 and the single address of a /32", () => {
    expect(expandCidr("192.0.2.10/31")).toEqual(["192.0.2.10", "192.0.2.11"]);
    expect(expandCidr("192.0.2.10/32")).toEqual(["192.0.2.10"]);
  });

  it("refuses ranges wider than /24 and malformed input", () => {
    expect(() => expandCidr("10.0.0.0/16")).toThrow(/65536 addresses/);
    expect(() => expandCidr("10.0.0.0/x")).toThrow(/valid CIDR/);
  });
});

describe("expandTargets", () => {
  it("trims, expands ranges and removes duplicates in order", () => {
    expect(
      expandTargets([" example.com ", "", "192.0.2.0/30", "192.0.2.1", "example.com"], 10),
    ).toEqual(["example.com", "192.0.2.1", "192.0.2.2"]);
  });

  it("enforces the per-launch cap after expansion", () => {
    expect(() => expandTargets(["192.0.2.0/29"], 5)).toThrow(/up to 5 hosts/);
    expect(expandTargets(["192.0.2.0/29"], 6)).toHaveLength(6);
  });
});
