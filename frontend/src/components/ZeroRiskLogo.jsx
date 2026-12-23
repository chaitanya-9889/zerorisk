export default function ZeroRiskLogo({
  size = 32,
  showWordmark = true,
  className = '',
  iconClassName = '',
}) {
  return (
    <span className={`inline-flex items-center gap-2 ${className}`}>
      <img
        src="/zerorisk-icon.png"
        alt="ZeroRisk"
        width={size}
        height={size}
        className={`shrink-0 object-contain drop-shadow-[0_0_8px_rgba(34,211,238,0.4)] ${iconClassName}`}
      />
      {showWordmark && (
        <span className="text-base font-bold tracking-tight">
          <span className="text-cyan-400">Zero</span>
          <span className="text-white">Risk</span>
        </span>
      )}
    </span>
  )
}
