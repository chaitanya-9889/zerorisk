export default function ZeroRiskLogo({ size = 24, showWordmark = true, className = '' }) {
  return (
    <span className={`inline-flex items-center gap-2 ${className}`}>
      <svg
        width={size}
        height={size}
        viewBox="0 0 32 32"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
        className="shrink-0 drop-shadow-[0_0_8px_rgba(34,211,238,0.45)]"
      >
        <path
          d="M16 2.5L5 7v8.2c0 6.8 4.7 12.9 11 14.3 6.3-1.4 11-7.5 11-14.3V7L16 2.5Z"
          stroke="url(#zr-shield-stroke)"
          strokeWidth="2.1"
          strokeLinejoin="round"
          fill="rgba(6, 182, 212, 0.1)"
        />
        <path
          d="M16 8.2L9.5 10.9v4.5c0 4 2.8 7.7 6.5 8.6 3.7-.9 6.5-4.6 6.5-8.6v-4.5L16 8.2Z"
          stroke="#22d3ee"
          strokeOpacity="0.45"
          strokeWidth="1.2"
          strokeLinejoin="round"
        />
        <path
          d="M12.2 16.2l2.6 2.6 5.2-5.4"
          stroke="#22d3ee"
          strokeWidth="2.1"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <defs>
          <linearGradient id="zr-shield-stroke" x1="5" y1="2.5" x2="27" y2="29.5" gradientUnits="userSpaceOnUse">
            <stop stopColor="#22d3ee" />
            <stop offset="1" stopColor="#06b6d4" />
          </linearGradient>
        </defs>
      </svg>
      {showWordmark && (
        <span className="text-base font-bold tracking-tight">
          <span className="text-cyan-400">Zero</span>
          <span className="text-white">Risk</span>
        </span>
      )}
    </span>
  )
}
