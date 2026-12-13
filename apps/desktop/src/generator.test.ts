// Password generator screen helpers (smoke: ui.generator). Run with `pnpm test`.

import { describe, expect, it } from "vitest";
import type { GeneratorOptions } from "./api";
import { hasCharacters, strengthOf } from "./components/GeneratorView";

const base: GeneratorOptions = {
  kind: "password", length: 20, upper: true, lower: true, digits: true, symbols: true,
  avoidAmbiguous: true, exclude: "", pinLength: 6, keyBytes: 32, keyFormat: "hex",
};

describe("generator", () => {
  it("smoke_ui_generator_strength_and_choice", () => {
    expect([strengthOf(19), strengthOf(60), strengthOf(100), strengthOf(256)])
      .toEqual(["weak", "fair", "strong", "very-strong"]);
    const none = { ...base, upper: false, lower: false, digits: false, symbols: false };
    expect(hasCharacters(base)).toBe(true);
    expect(hasCharacters(none)).toBe(false);
    // A PIN or a key does not depend on the password's character choice.
    expect(hasCharacters({ ...none, kind: "pin" })).toBe(true);
    expect(hasCharacters({ ...none, kind: "key" })).toBe(true);
  });
});
