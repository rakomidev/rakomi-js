'use client';

import { useContext } from 'react';

import { RakomiLocaleContext } from '../../context.js';
import type { Locale } from '../../i18n/types.js';

/**
 * The locale the billing components format prices, dates and day counts in: the component's
 * `locale` prop, then the provider's, then English — the same cascade `useTranslation` uses for
 * the strings, so the numbers and the words never disagree.
 */
export function useBillingLocale(componentLocale?: Locale): Locale {
  const providerLocale = useContext(RakomiLocaleContext);
  return componentLocale ?? providerLocale ?? 'en';
}

/** A day count in words with the locale's own plural form ("1 day", "7 days", "5 dni"). */
export function formatDays(locale: Locale, days: number): string {
  return new Intl.NumberFormat(locale, { style: 'unit', unit: 'day', unitDisplay: 'long' }).format(days);
}
