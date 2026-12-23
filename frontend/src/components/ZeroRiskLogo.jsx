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
        className={`shrink-0 rounded-lg object-cover ${iconClassName}`}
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
