import React, { useId } from 'react';

const CLAUDE_RAYS: ReadonlyArray<readonly [number, number, number]> = [
  [0, -13.2, 2.4], [32, -11.4, 2.1], [60, -12.6, 2.2],
  [92, -11.8, 2.3], [122, -13.0, 2.2], [150, -11.2, 2.1],
  [180, -13.2, 2.4], [212, -11.4, 2.1], [240, -12.6, 2.2],
  [272, -11.8, 2.3], [302, -13.0, 2.2], [330, -11.2, 2.1],
];

const ClaudeStarburstGroup: React.FC<{ color?: string; scale?: number; tx?: number; ty?: number }> = ({
  color = '#D97757', scale = 1, tx = 0, ty = 0,
}) => (
  <g transform={`translate(${tx},${ty}) scale(${scale})`} fill={color}>
    {CLAUDE_RAYS.map(([deg, len, w]) => (
      <rect key={deg} x={-w / 2} y={len} width={w} height={Math.abs(len) + 2.2} rx={w / 2} transform={`rotate(${deg})`} />
    ))}
    <circle cx={0} cy={0} r={3.5} />
  </g>
);

export const ClaudeBrandIcon: React.FC<{ size?: number }> = React.memo(({ size = 14 }) => (
  <svg width={size} height={size} viewBox="-15 -15 30 30" style={{ display: 'block', flexShrink: 0 }} aria-hidden="true">
    <ClaudeStarburstGroup color="#D97757" />
  </svg>
));

export const AntigravityBrandIcon: React.FC<{ size?: number }> = React.memo(({ size = 14 }) => {
  const gradId = `ag-grad-${useId().replace(/:/g, '')}`;
  return (
    <svg width={size} height={size} viewBox="-15 -15 30 30" style={{ display: 'block', flexShrink: 0 }} aria-hidden="true">
      <defs>
        <linearGradient id={gradId} x1="-11" y1="10" x2="11" y2="-10" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#4285F4" />
          <stop offset="38%" stopColor="#34A853" />
          <stop offset="72%" stopColor="#FBBC05" />
          <stop offset="100%" stopColor="#EA4335" />
        </linearGradient>
      </defs>
      <g transform="translate(0,0.4) scale(1.05)">
        <path d="M -9.2 9.4 C -5.4 -1.2, -3.1 -9.8, 0 -9.8 C 3.1 -9.8, 5.4 -1.2, 9.2 9.4" fill="none" stroke={`url(#${gradId})`} strokeWidth="4.4" strokeLinecap="round" strokeLinejoin="round" />
        <path d="M -5.4 3.4 Q 0 -1.0 5.4 3.4" fill="none" stroke={`url(#${gradId})`} strokeWidth="2.6" strokeLinecap="round" opacity="0.84" />
      </g>
    </svg>
  );
});

export const AppBrandIcon: React.FC<{ size?: number }> = React.memo(({ size = 22 }) => {
  const uid = useId().replace(/:/g, '');
  const bgId = `app-bg-${uid}`, clId = `app-cl-${uid}`, agId = `app-ag-${uid}`;
  return (
    <svg width={size} height={size} viewBox="0 0 100 100" fill="none" style={{ display: 'block', flexShrink: 0 }} aria-hidden="true">
      <defs>
        <linearGradient id={bgId} x1="50" y1="0" x2="50" y2="100" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FAFBFC" />
          <stop offset="100%" stopColor="#E2E6EE" />
        </linearGradient>
        <linearGradient id={clId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#E48464" />
          <stop offset="100%" stopColor="#CA6645" />
        </linearGradient>
        <linearGradient id={agId} x1="-11" y1="10" x2="11" y2="-10" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#4285F4" />
          <stop offset="38%" stopColor="#34A853" />
          <stop offset="72%" stopColor="#FBBC05" />
          <stop offset="100%" stopColor="#EA4335" />
        </linearGradient>
      </defs>
      <rect x="4" y="4" width="92" height="92" rx="22" fill={`url(#${bgId})`} stroke="rgba(0,0,0,0.11)" strokeWidth="1.5" />
      <rect x="16" y="18" width="44" height="44" rx="12" fill={`url(#${clId})`} />
      <ClaudeStarburstGroup color="#FFFFFF" scale={1.15} tx={38} ty={40} />
      <rect x="40" y="38" width="44" height="44" rx="12" fill="#FFFFFF" stroke="rgba(0,0,0,0.08)" strokeWidth="1.2" />
      <g transform="translate(62,60.5) scale(1.32)">
        <path d="M -9.2 9.4 C -5.4 -1.2, -3.1 -9.8, 0 -9.8 C 3.1 -9.8, 5.4 -1.2, 9.2 9.4" fill="none" stroke={`url(#${agId})`} strokeWidth="4.5" strokeLinecap="round" strokeLinejoin="round" />
        <path d="M -5.4 3.4 Q 0 -1.0 5.4 3.4" fill="none" stroke={`url(#${agId})`} strokeWidth="2.7" strokeLinecap="round" opacity="0.84" />
      </g>
      <circle cx="26" cy="74" r="6.5" fill="#34C759" stroke="#FFFFFF" strokeWidth="2.5" />
    </svg>
  );
});
