// Localization for the panel (ADR 0006). Uses the same Fluent files as the Rust core.
// Brand terms are injected from the branding pack as string-literal placeables.

import { FluentBundle, FluentResource, type FluentVariable } from "@fluent/bundle";
import enMain from "../../../i18n/locales/en/main.ftl?raw";
import enPanel from "../../../i18n/locales/en/panel.ftl?raw";
import trMain from "../../../i18n/locales/tr/main.ftl?raw";
import trPanel from "../../../i18n/locales/tr/panel.ftl?raw";

export const SOURCE_LOCALE = "en";
export const PSEUDO_LOCALE = "en-XA";
export const SOURCES: Record<string, string[]> = {
  en: [enMain, enPanel],
  tr: [trMain, trPanel],
};

export interface Brand {
  productName: string;
  tagline: string;
  vendorName: string;
}

export type Args = Record<string, FluentVariable>;
export type Translate = (id: string, args?: Args) => string;

function literal(value: string): string {
  // Escape for a Fluent string literal; control characters are dropped.
  return value
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\p{Cc}/gu, "");
}

export function brandResource(brand: Brand): string {
  return [
    `-product-name = { "${literal(brand.productName)}" }`,
    `-product-tagline = { "${literal(brand.tagline)}" }`,
    `-vendor-name = { "${literal(brand.vendorName)}" }`,
    "",
  ].join("\n");
}

const LOWER = "àƀçđéƒĝĥîĵķļɱñöþǫŕšţûṽŵẋýž";
const UPPER = "ÀƁÇĐÉƑĜĤÎĴĶĻṀÑÖÞǪŔŠŢÛṼŴẊÝŽ";

/** Same transform as the Rust pseudo-locale: accents letters, doubles vowels. */
export function pseudo(text: string): string {
  let out = "";
  for (const c of text) {
    const lower = c >= "a" && c <= "z";
    const upper = c >= "A" && c <= "Z";
    if (!lower && !upper) {
      out += c;
      continue;
    }
    const table = lower ? LOWER : UPPER;
    const base = lower ? 97 : 65;
    const mapped = [...table][c.charCodeAt(0) - base] ?? c;
    out += "aeiouAEIOU".includes(c) ? mapped + mapped : mapped;
  }
  return out;
}

function makeBundle(locale: string, brand: Brand, isPseudo: boolean): FluentBundle {
  const bundle = new FluentBundle(locale, {
    useIsolating: true,
    transform: isPseudo ? pseudo : (s: string) => s,
  });
  bundle.addResource(new FluentResource(brandResource(brand)));
  for (const source of SOURCES[locale] ?? []) {
    bundle.addResource(new FluentResource(source));
  }
  return bundle;
}

/** Pick a shipped locale for a BCP 47 tag. */
export function negotiate(tag: string): string {
  if (tag.toLowerCase() === PSEUDO_LOCALE.toLowerCase()) return PSEUDO_LOCALE;
  const language = tag.split(/[-_]/)[0]?.toLowerCase() ?? SOURCE_LOCALE;
  return language in SOURCES ? language : SOURCE_LOCALE;
}

export function createTranslator(locale: string, brand: Brand): Translate {
  const resolved = negotiate(locale);
  const isPseudo = resolved === PSEUDO_LOCALE;
  const lang = isPseudo ? SOURCE_LOCALE : resolved;
  const primary = makeBundle(lang, brand, isPseudo);
  const fallback = lang === SOURCE_LOCALE ? null : makeBundle(SOURCE_LOCALE, brand, false);

  return (id, args) => {
    for (const bundle of [primary, fallback]) {
      const message = bundle?.getMessage(id);
      if (bundle && message?.value) {
        const text = bundle.formatPattern(message.value, args ?? null, []);
        return isPseudo ? `[${text}]` : text;
      }
    }
    return `{${id}}`;
  };
}
