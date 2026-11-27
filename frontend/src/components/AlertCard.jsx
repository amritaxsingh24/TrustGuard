import React from 'react';
import StatusBadge from './StatusBadge';
import { formatUtcIso } from '../dateUtils';

export default function AlertCard({ alert }) {
  const sev = String(alert.severity || '').toUpperCase();
  const severityToneClass =
    sev === 'CRITICAL' || sev === 'HIGH'
      ? 'alert-card-danger'
      : sev === 'MEDIUM'
      ? 'alert-card-warning'
      : 'alert-card-neutral';

  return (
    <div className={`card alert-card ${severityToneClass}`}>
      <div className="alert-card-header">
        <div className="alert-card-badges">
          <StatusBadge status={alert.severity} />
          <StatusBadge status={alert.outcomeClassification} />
          <strong className="mono alert-card-rule">{alert.ruleName}</strong>
        </div>
        <span className="mono alert-card-time">
          {alert.timestamp ? formatUtcIso(alert.timestamp) : ''}
        </span>
      </div>
      <p className="alert-card-explanation">{alert.explanation}</p>
      <div className="alert-card-meta">
        <span className="alert-meta-item">
          <strong>Actor:</strong> <span className="mono">{alert.actor}</span>
        </span>
        <span className="alert-meta-item">
          <strong>Path:</strong> <span className="mono">{alert.servicePath}</span>
        </span>
        <span className="alert-meta-item">
          <strong>Events:</strong>{' '}
          <span className="mono">{Array.isArray(alert.eventIds) ? alert.eventIds.join(', ') : ''}</span>
        </span>
        {alert.correlationId && (
          <span className="alert-meta-item">
            <strong>Correlation:</strong> <span className="mono">{alert.correlationId}</span>
          </span>
        )}
      </div>
    </div>
  );
}
