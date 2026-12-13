// Frontend localization tests (smoke: ui.i18n). Run with `pnpm test`.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { brandResource, createTranslator, negotiate, pseudo } from "./i18n";
import { ERROR_CODES, KNOWN_FIELDS, LOCK_NOTICES, errorMessageId, fieldLabel, fieldLabelId, shortcutFromKey } from "./model";

const brand = { productName: "Acme Access", tagline: "Acme, securely.", vendorName: "Acme Corp" };
const LOCALES = ["en", "tr"];

function messageIds(locale: string): Set<string> {
  const ids = new Set<string>();
  for (const file of ["main.ftl", "panel.ftl"]) {
    const path = fileURLToPath(new URL(`../../../i18n/locales/${locale}/${file}`, import.meta.url));
    for (const match of readFileSync(path, "utf8").matchAll(/^([a-z][a-z0-9-]*) =/gm)) {
      if (match[1]) ids.add(match[1]);
    }
  }
  return ids;
}

describe("ui i18n", () => {
  it("smoke_ui_every_dynamic_message_exists", () => {
    const dynamic = [
      ...KNOWN_FIELDS.map(fieldLabelId),
      ...ERROR_CODES.map(errorMessageId),
      ...Object.values(LOCK_NOTICES).filter((id): id is string => !!id),
      "language-en",
      "language-tr",
    ];
    for (const locale of LOCALES) {
      const ids = messageIds(locale);
      const missing = dynamic.filter((id) => !ids.has(id));
      expect(missing, `missing in ${locale}`).toEqual([]);
    }
  });

  it("smoke_ui_translator_formats_with_brand", () => {
    const en = createTranslator("en-US", brand);
    const tr = createTranslator("tr-TR", brand);
    const strip = (s: string) => s.replace(/[⁨⁩]/g, "");
    expect(strip(en("setup-intro"))).toContain("Acme Corp");
    expect(strip(tr("setup-hint", { min: 10 }))).toBe("En az 10 karakter. Uzun bir parola cümlesi en iyisidir.");
    expect(en("no-such-id")).toBe("{no-such-id}");
    expect(tr("tray-quit")).toBe("Çıkış");
  });

  it("smoke_ui_pseudo_locale", () => {
    const t = createTranslator("en-XA", brand);
    const text = t("panel-lock");
    expect(text.startsWith("[") && text.endsWith("]")).toBe(true);
    expect(/[A-Za-z]/.test(text)).toBe(false);
    expect(pseudo("Usage")).toBe("ÛÛšààĝéé");
  });

  it("smoke_ui_field_labels_user_and_builtin", () => {
    const t = createTranslator("tr", brand);
    expect(fieldLabel("username", t)).toBe("Kullanıcı adı");
    expect(fieldLabel("Login URL", t)).toBe("Login URL");
  });

  it("smoke_ui_shortcut_from_key_press", () => {
    const press = (code: string, mods: Partial<Record<"ctrlKey" | "altKey" | "shiftKey" | "metaKey", boolean>> = {}) =>
      shortcutFromKey({ code, ctrlKey: false, altKey: false, shiftKey: false, metaKey: false, ...mods });
    expect(press("KeyK", { ctrlKey: true, altKey: true })).toBe("Ctrl+Alt+K");
    expect(press("Digit5", { ctrlKey: true, shiftKey: true })).toBe("Ctrl+Shift+5");
    expect(press("F12", { metaKey: true })).toBe("Win+F12");
    expect(press("Space", { ctrlKey: true })).toBe("Ctrl+Space");
    expect(press("ControlLeft", { ctrlKey: true })).toBeNull();
    expect(press("Enter", { ctrlKey: true })).toBeNull();
  });

  it("negotiates locales and escapes brand values", () => {
    expect(negotiate("tr_TR")).toBe("tr");
    expect(negotiate("de-DE")).toBe("en");
    expect(brandResource({ productName: 'A"B\\', tagline: "x\ny", vendorName: "v" })).toContain(
      '-product-name = { "A\\"B\\\\" }',
    );
  });
});
