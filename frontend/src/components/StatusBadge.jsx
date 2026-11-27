import React from 'react';

const TONE_MAP = {
  ACTIVE: 'green',
  ALLOW: 'green',
  ALLOWED: 'green',
  COMMITTED: 'green',
  ACKNOWLEDGED: 'green',
  VERIFIED: 'green',
  DELIVERED: 'green',
  ONLINE: 'green',
  MEASURED_PASS: 'green',
  RESTORED: 'green',
  RESUMED: 'green',
  YES: 'green',
  VALID: 'green',
  PASS: 'green',
  RECORDED: 'green',
  DISTRIBUTED: 'amber',
  PENDING: 'amber',
  DEGRADED: 'amber',
  MEDIUM: 'amber',
  PENDING_DELIVERY: 'amber',
  DENIED_ATTEMPT: 'amber',
  NEEDS_REVIEW: 'amber',
  RETIRED: 'amber',
  SHIPPED: 'blue',
  REVOKED: 'red',
  DENY: 'red',
  DENIED: 'red',
  FAILED: 'red',
  REJECTED: 'red',
  CORRUPTED: 'red',
  TAMPERED: 'red',
  DISABLED: 'red',
  BLOCKED: 'red',
  BROKEN: 'red',
  CRITICAL: 'red',
  HIGH: 'red',
  CONFIRMED_VIOLATION: 'red',
  NO: 'red',
  CANCELLED: 'red',
  CANCEL: 'red',
  INFO: 'dark',
  LOW: 'dark',
  PREPARED: 'dark',
  CLOSED: 'dark',
  SENT: 'dark',
  NOT_RESTORED: 'dark',
  IN_ORDER: 'dark',
  OUT_OF_ORDER: 'amber',
};

const VARIANT_TO_TONE = {
  success: 'green',
  warning: 'amber',
  danger: 'red',
  info: 'dark',
  neutral: 'dark',
  lavender: 'dark',
  pink: 'amber',
};

/* Security node / verified identity icon for active/online/delivered */
function ActiveNodeIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 2l7 3.5V11c0 5-3.3 9.3-7 11-3.7-1.7-7-6-7-11V5.5L12 2z" />
      <path d="M9 12.2l2 2 4-4" />
    </svg>
  );
}

function PendingIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7v5l3 2" />
    </svg>
  );
}

function ShippedIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M5 12h14M12 5l7 7-7 7" />
    </svg>
  );
}

function CancelledIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="12" cy="12" r="9" />
      <path d="M15 9l-6 6M9 9l6 6" />
    </svg>
  );
}

function CheckIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M5 13l4 4L19 7" />
    </svg>
  );
}

function WarningIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 9v4m0 4h.01M10.3 3.9L2.8 17a2 2 0 001.7 3h15a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z" />
    </svg>
  );
}

function InfoIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="12" cy="12" r="9" />
      <path d="M12 16v-4M12 8h.01" />
    </svg>
  );
}

function StatusIcon({ tone, normalized }) {
  // Use context-aware icons
  if (normalized === 'ACTIVE' || normalized === 'ONLINE') return <ActiveNodeIcon />;
  if (normalized === 'DELIVERED') return <CheckIcon />;
  if (normalized === 'SHIPPED') return <ShippedIcon />;
  if (normalized === 'PENDING' || normalized === 'PENDING_DELIVERY') return <PendingIcon />;
  if (normalized === 'CANCELLED' || normalized === 'CANCEL' || normalized === 'REVOKED') return <CancelledIcon />;
  if (tone === 'green') return <CheckIcon />;
  if (tone === 'amber') return <WarningIcon />;
  if (tone === 'red') return <CancelledIcon />;
  return <InfoIcon />;
}

export function DotStatus({ label, tone = 'green' }) {
  const colors = {
    green: 'var(--status-green-text)',
    amber: 'var(--status-amber-text)',
    red: 'var(--status-red-text)',
    blue: 'var(--status-blue-text)',
    dark: 'var(--status-dark-text)',
  };
  const c = colors[tone] || colors.dark;
  return (
    <span className="dot-inline" style={{ color: c }}>
      <span className="dot-circle" style={{ background: c }} />
      <span>{label}</span>
    </span>
  );
}

export default function StatusBadge({ status, variant }) {
  const normalized = String(status || '').toUpperCase();
  const tone = variant ? (VARIANT_TO_TONE[variant] || 'dark') : (TONE_MAP[normalized] || 'dark');
  return (
    <span className={`status-inline status-${tone}`}>
      <StatusIcon tone={tone} normalized={normalized} />
      <span>{status}</span>
    </span>
  );
}
