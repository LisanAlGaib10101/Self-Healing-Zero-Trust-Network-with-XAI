import React from 'react';

export default function ShapPanel({ events }) {
  // Find the latest event with a SHAP explanation
  const event = events.find(e => e.shap_explanation != null);

  if (!event) {
    return (
      <div style={{ padding: '20px', textAlign: 'center', color: 'var(--text-muted)' }}>
        No SHAP explanations available yet. (Explanations trigger at MONITOR threshold).
      </div>
    );
  }

  const explanation = event.shap_explanation;

  const {
    prediction,
    confidence,
    top_features = [],
    human_explanation
  } = explanation;

  const isAttack = prediction === 'attack';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px', height: '100%' }}>

      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          paddingBottom: '12px',
          borderBottom: '1px solid var(--border)'
        }}
      >
        <div>
          <p
            style={{
              fontSize: '0.75rem',
              color: 'var(--text-muted)',
              marginBottom: '4px'
            }}
          >
            Prediction
          </p>

          <p
            style={{
              fontWeight: 600,
              color: isAttack ? 'var(--red)' : 'var(--green)'
            }}
          >
            {isAttack ? 'Attack' : 'Normal'}
          </p>
        </div>

        <div style={{ textAlign: 'right' }}>
          <p
            style={{
              fontSize: '0.75rem',
              color: 'var(--text-muted)',
              marginBottom: '4px'
            }}
          >
            Confidence
          </p>

          <p style={{ fontWeight: 600 }}>
            {typeof confidence === 'number'
              ? `${(confidence * 100).toFixed(2)}%`
              : 'N/A'}
          </p>
        </div>
      </div>

      {human_explanation && (
        <div
          style={{
            fontSize: '0.85rem',
            color: 'var(--text-muted)',
            lineHeight: '1.5'
          }}
        >
          {human_explanation}
        </div>
      )}

      <div className="shap-list">
        {top_features.map((tf, i) => {
          const contribution = Number(tf.contribution) || 0;
          const isPositive = contribution > 0;
          const color = isPositive ? 'var(--red)' : 'var(--green)';
          const width = Math.min(100, (Math.abs(contribution) / 0.5) * 100);

          return (
            <div key={i} className="shap-item">
              <div style={{ width: '30%', fontWeight: 500 }}>
                {tf.feature}
              </div>

              <div className="shap-bar-container">
                <div
                  className="shap-bar"
                  style={{
                    backgroundColor: color,
                    width: `${width}%`,
                    left: isPositive ? '50%' : `calc(50% - ${width}%)`
                  }}
                />

                <div
                  style={{
                    position: 'absolute',
                    left: '50%',
                    top: 0,
                    bottom: 0,
                    width: '1px',
                    background: 'rgba(255,255,255,0.2)'
                  }}
                />
              </div>

              <div
                style={{
                  width: '20%',
                  textAlign: 'right',
                  color,
                  fontWeight: 600
                }}
              >
                {isPositive ? '+' : ''}
                {contribution.toFixed(4)}
              </div>
            </div>
          );
        })}
      </div>

    </div>
  );
}
