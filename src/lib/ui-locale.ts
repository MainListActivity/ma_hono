export type UiLocale = "zh" | "en";

function matchUiLocale(tag: string): UiLocale | undefined {
  try {
    const language = new Intl.Locale(tag).language;
    if (language === "en" || language === "zh") return language;
  } catch {
    // Invalid or unsupported language tags do not prevent sign-in.
  }
  return undefined;
}

export function localeFromUiLocales(value: string | null | undefined): UiLocale | undefined {
  for (const tag of value?.trim().split(/\s+/u) ?? []) {
    const locale = matchUiLocale(tag);
    if (locale) return locale;
  }
  return undefined;
}

export function resolveUiLocale(
  uiLocales: string | null | undefined,
  acceptLanguage: string | undefined
): UiLocale {
  const requested = localeFromUiLocales(uiLocales);
  if (requested) return requested;

  let preferred: UiLocale = "zh";
  let highestWeight = 0;
  for (const range of acceptLanguage?.split(",") ?? []) {
    const [tag, quality] = range.split(";").map((part) => part.trim());
    const locale = matchUiLocale(tag);
    const weight = quality === undefined ? 1 : Number(/^q\s*=\s*(0(?:\.\d{0,3})?|1(?:\.0{0,3})?)$/iu.exec(quality)?.[1]);
    if (locale && weight > highestWeight) {
      highestWeight = weight;
      preferred = locale;
    }
  }
  return preferred;
}
