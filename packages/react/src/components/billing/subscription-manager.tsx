'use client';

import React, { useEffect, useRef } from 'react';

import { resolveClassName, useGlobalAppearance } from '../../appearance.js';
import { useBaasSubscription } from '../../hooks/use-baas-subscription.js';
import { useBranding } from '../../hooks/use-branding.js';
import { useTranslation } from '../../hooks/use-translation.js';
import type { TranslationKey } from '../../i18n/types.js';
import { AuthErrorBoundary } from '../../internal/auth-error-boundary.js';
import { applyBranding } from '../../internal/branding-styles.js';
import { formatDays, useBillingLocale } from './billing-locale.js';
import type { SubscriptionManagerProps } from './types.js';

const STATUS_COLORS: Record<string, string> = {
  active: '#16a34a',
  trialing: '#2563eb',
  past_due: '#ea580c',
  cancelled: '#6b7280',
};

const STATUS_LABELS: Record<string, TranslationKey> = {
  active: 'billing.subscription.status.active',
  trialing: 'billing.subscription.status.trialing',
  past_due: 'billing.subscription.status.pastDue',
  cancelled: 'billing.subscription.status.cancelled',
};

function SubscriptionManagerInner(props: SubscriptionManagerProps): React.ReactElement {
  const {
    tenantSlug,
    className,
    style,
    locale,
    translations,
    onSubscriptionChange,
    fallback,
  } = props;

  const t = useTranslation(locale, undefined, translations);
  const intlLocale = useBillingLocale(locale);
  const { branding } = useBranding();
  const brandingStyle = applyBranding(branding);
  const globalAppearance = useGlobalAppearance();
  const cls = (element: string) => resolveClassName(element, props.appearance, globalAppearance);

  const { subscription, isLoading, error } = useBaasSubscription({ tenantSlug });

  const onSubscriptionChangeRef = useRef(onSubscriptionChange);
  onSubscriptionChangeRef.current = onSubscriptionChange;

  useEffect(() => {
    if (!onSubscriptionChange) return;

    const handleFocus = () => {
      onSubscriptionChangeRef.current?.();
    };

    window.addEventListener('focus', handleFocus);
    return () => window.removeEventListener('focus', handleFocus);
  }, [!!onSubscriptionChange]);

  const formatDate = (iso: string | null): string => {
    if (!iso) return '';
    return new Intl.DateTimeFormat(intlLocale, { dateStyle: 'medium' }).format(new Date(iso));
  };

  const getDaysRemaining = (iso: string | null): number => {
    if (!iso) return 0;
    const ms = new Date(iso).getTime() - Date.now();
    return Math.max(0, Math.ceil(ms / 86_400_000));
  };

  if (isLoading) {
    return (
      <div
        data-rakomi-subscription-manager
        style={{ ...brandingStyle, ...style }}
        className={cls('root') || className}
        aria-busy="true"
      >
        <div data-rakomi-skeleton style={{ height: '120px', background: '#f0f0f0', borderRadius: '8px' }} />
      </div>
    );
  }

  if (error === 'NOT_SIGNED_IN') {
    return (
      <div
        data-rakomi-subscription-manager
        style={{ ...brandingStyle, ...style }}
        className={cls('root') || className}
      >
        {fallback ?? <p>{t('billing.subscription.signInRequired')}</p>}
      </div>
    );
  }

  if (!subscription) {
    return (
      <div
        data-rakomi-subscription-manager
        style={{ ...brandingStyle, ...style }}
        className={cls('root') || className}
      >
        {fallback ?? <p>{t('billing.subscription.none')}</p>}
      </div>
    );
  }

  const statusColor = STATUS_COLORS[subscription.status] ?? '#6b7280';
  const statusLabelKey = STATUS_LABELS[subscription.status];
  const statusLabel = statusLabelKey ? t(statusLabelKey) : subscription.status;

  return (
    <div
      data-rakomi-subscription-manager
      style={{ ...brandingStyle, ...style }}
      className={cls('root') || className}
    >
      <p data-rakomi-plan-name>{subscription.plan_name}</p>
      <span
        role="status"
        aria-live="polite"
        data-rakomi-status={subscription.status}
        style={{ color: statusColor, fontWeight: 600 }}
      >
        {statusLabel}
      </span>

      {subscription.status === 'trialing' && subscription.trial_end && (
        <p data-rakomi-trial-end>
          {t('billing.subscription.trialEnds', {
            date: formatDate(subscription.trial_end),
            duration: formatDays(intlLocale, getDaysRemaining(subscription.trial_end)),
          })}
        </p>
      )}

      {subscription.status === 'past_due' && (
        <p data-rakomi-past-due>
          {t('billing.subscription.pastDue')}
        </p>
      )}

      {subscription.status === 'cancelled' && (
        <p data-rakomi-cancelled>
          {t('billing.subscription.cancelled')}
        </p>
      )}

      {subscription.current_period_end && subscription.status !== 'cancelled' && (
        <p data-rakomi-renewal>
          {t('billing.subscription.renews', { date: formatDate(subscription.current_period_end) })}
        </p>
      )}
    </div>
  );
}

export function SubscriptionManager(props: SubscriptionManagerProps): React.ReactElement {
  return (
    <AuthErrorBoundary locale={props.locale} translations={props.translations}>
      <SubscriptionManagerInner {...props} />
    </AuthErrorBoundary>
  );
}
