import type React from 'react';

import type { AppearanceConfig } from '../../appearance.js';
import type { Locale, Translations } from '../../i18n/types.js';

export interface PricingTableProps {
  tenantSlug: string;
  className?: string;
  style?: React.CSSProperties;
  appearance?: AppearanceConfig;
  locale?: Locale;
  /** Overrides for the component's strings; keys not given use the locale's dictionary. */
  translations?: Partial<Translations>;
  currentPlanId?: string;
  recommendedPlanId?: string;
  emptyContent?: React.ReactNode;
  onSelectPlan?: (plan: {
    planId: string;
    planName: string;
    priceCents: number;
    currency: string;
    interval: string;
  }) => void;
}

export interface SubscriptionManagerProps {
  tenantSlug: string;
  className?: string;
  style?: React.CSSProperties;
  appearance?: AppearanceConfig;
  locale?: Locale;
  /** Overrides for the component's strings; keys not given use the locale's dictionary. */
  translations?: Partial<Translations>;
  onManage?: () => void;
  onSubscriptionChange?: () => void;
  fallback?: React.ReactNode;
}

export interface CustomerPortalProps {
  tenantSlug: string;
  children?: React.ReactNode;
  returnUrl?: string;
  locale?: Locale;
  /** Overrides for the component's strings; keys not given use the locale's dictionary. */
  translations?: Partial<Translations>;
  className?: string;
  style?: React.CSSProperties;
}
