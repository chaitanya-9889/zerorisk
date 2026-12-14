import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Activity,
  AlertCircle,
  BarChart3,
  Clock,
  Flame,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import apiClient, { extractApiError } from '../api/client'

const CHANNEL_DISPLAY = [
  { key: 'url', label: 'URL', color: '#22d3ee' },
  { key: 'sms', label: 'SMS', color: '#fbbf24' },
  { key: 'email', label: 'Email', color: '#818cf8' },
  { key: 'image', label: 'Image / QR', color: '#fb7185' },
]

const STATUS_COLORS = {
  Confirmed: '#fb7185',
  'False Positive': '#34d399',
  'Under Review': '#fbbf24',
  'Auto-scored': '#22d3ee',
  Submitted: '#94a3b8',
}

const TOOLTIP_STYLE = {
  backgroundColor: '#0f172a',
  border: '1px solid #334155',
  borderRadius: '10px',
  color: '#f8fafc',
  fontSize: '12px',
}

function formatShortDay(dateStr) {
  if (!dateStr) return ''
  const parts = String(dateStr).split('-')
  if (parts.length !== 3) return dateStr
  return `${parts[1]}/${parts[2]}`
}

export default function AdminAnalyticsPage() {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const loadAnalytics = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const response = await apiClient.get('/admin/analytics')
      setData(response.data)
    } catch (err) {
      setError(extractApiError(err, 'Unable to load Admin Analytics from server.'))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    let cancelled = false
    apiClient
      .get('/admin/analytics')
      .then((response) => {
        if (!cancelled) {
          setData(response.data)
          setError('')
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(extractApiError(err, 'Unable to load Admin Analytics from server.'))
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false)
        }
      })
    return () => {
      cancelled = true
    }
  }, [])

  const channelChartData = useMemo(() => {
    const counts = data?.counts_by_channel || {}
    return CHANNEL_DISPLAY.map((ch) => ({
      name: ch.label,
      count: Number(counts[ch.key] || 0),
      color: ch.color,
    }))
  }, [data])

  const verdictChartData = useMemo(() => {
    const breakdown = data?.verdict_breakdown || []
    return breakdown.filter((item) => item.count > 0 || item.status !== 'Submitted')
  }, [data])

  const activeVerdictSlices = useMemo(
    () => verdictChartData.filter((item) => item.count > 0),
    [verdictChartData],
  )

  const dailyTrendData = useMemo(() => {
    return (data?.daily_trend || []).map((point) => ({
      ...point,
      dayLabel: formatShortDay(point.date),
    }))
  }, [data])

  const vectorChartData = useMemo(() => {
    return (data?.trending_vectors || []).map((vec) => ({
      ...vec,
      shortLabel: vec.label.length > 22 ? `${vec.label.slice(0, 20)}...` : vec.label,
    }))
  }, [data])

  const fpRatePct = ((data?.false_positive_rate ?? 0) * 100).toFixed(1)

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
      {/* Header */}
      <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-rose-500/30 bg-rose-500/10 px-3 py-1 text-xs font-semibold text-rose-300">
            <BarChart3 className="h-3.5 w-3.5" />
            <span>Platform Telemetry &amp; Model Accuracy</span>
          </div>
          <h1 className="mt-3 text-2xl font-bold tracking-tight text-white sm:text-3xl">
            Admin Analytics Dashboard
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Real-time submission volume, analyst verdict precision, 14-day trend, and active scam
            vectors.
          </p>
        </div>

        <button
          type="button"
          onClick={loadAnalytics}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-semibold text-slate-200 transition hover:border-slate-500 hover:text-white disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {error && (
        <div
          role="alert"
          className="mb-6 flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-200"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {loading && !data ? (
        <div className="space-y-6">
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            {[0, 1, 2, 3].map((idx) => (
              <div
                key={idx}
                className="h-24 animate-pulse rounded-xl border border-slate-800 bg-slate-900/70"
              />
            ))}
          </div>
          <div className="grid gap-6 lg:grid-cols-2">
            {[0, 1, 2, 3].map((idx) => (
              <div
                key={idx}
                className="h-80 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/70"
              />
            ))}
          </div>
        </div>
      ) : data ? (
        <>
          {/* Top KPI Row */}
          <div data-testid="admin-kpi-grid" className="mb-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Total Submissions</span>
                <Activity className="h-4 w-4 text-cyan-400" />
              </div>
              <p className="mt-2 text-2xl font-bold text-white">{data.total_reports}</p>
              <p className="mt-1 text-[11px] text-slate-500">
                Reviewed verdicts: {data.reviewed_count}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>False-Positive Rate</span>
                <ShieldCheck className="h-4 w-4 text-emerald-400" />
              </div>
              <p className="mt-2 text-2xl font-bold text-emerald-400">{fpRatePct}%</p>
              <p className="mt-1 text-[11px] text-slate-500">
                {data.confirmed_count} Confirmed vs. {data.false_positive_count} False Positive
              </p>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Average Risk Score</span>
                <ShieldAlert className="h-4 w-4 text-rose-400" />
              </div>
              <p className="mt-2 text-2xl font-bold text-rose-400">
                {Number(data.average_risk_score || 0).toFixed(1)}
                <span className="text-xs font-normal text-slate-400"> / 100</span>
              </p>
              <p className="mt-1 text-[11px] text-slate-500">
                {data.high_risk_count} High-Risk (&ge; 70)
              </p>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Pending Analyst Queue</span>
                <Clock className="h-4 w-4 text-amber-400" />
              </div>
              <p className="mt-2 text-2xl font-bold text-amber-300">{data.pending_review_count}</p>
              <p className="mt-1 text-[11px] text-slate-500">
                Auto-scored &amp; Under Review
              </p>
            </div>
          </div>

          {data.total_reports === 0 ? (
            <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-10 text-center">
              <p className="text-sm font-medium text-slate-300">
                No reports recorded yet. Submit a URL, SMS, email, or Image / QR scan to populate
                platform charts.
              </p>
            </div>
          ) : (
            <>
              {/* Charts Grid */}
              <div data-testid="admin-charts-grid" className="grid gap-6 lg:grid-cols-2">
                {/* Chart 1: Submission Volume by Channel */}
                <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
                  <div className="mb-4 flex items-center justify-between">
                    <div>
                      <h2 className="text-sm font-bold text-white">Submission Volume by Channel</h2>
                      <p className="text-xs text-slate-400">
                        Multi-channel distribution across URL, SMS, Email, and Image / QR
                      </p>
                    </div>
                  </div>
                  <div className="h-64 w-full min-w-0">
                    <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                      <BarChart data={channelChartData} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                        <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={12} />
                        <Tooltip contentStyle={TOOLTIP_STYLE} />
                        <Bar dataKey="count" name="Reports" radius={[6, 6, 0, 0]}>
                          {channelChartData.map((entry) => (
                            <Cell key={entry.name} fill={entry.color} />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </section>

                {/* Chart 2: Verdict & Lifecycle Breakdown */}
                <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
                  <div className="mb-4">
                    <h2 className="text-sm font-bold text-white">Verdict &amp; Lifecycle Breakdown</h2>
                    <p className="text-xs text-slate-400">
                      Current status split across all {data.total_reports} submitted reports
                    </p>
                  </div>
                  <div className="grid items-center gap-4 sm:grid-cols-[220px_1fr]">
                    <div className="h-56 w-full min-w-0">
                      <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                        <PieChart>
                          <Pie
                            data={activeVerdictSlices}
                            dataKey="count"
                            nameKey="status"
                            cx="50%"
                            cy="50%"
                            innerRadius={52}
                            outerRadius={82}
                            paddingAngle={3}
                          >
                            {activeVerdictSlices.map((entry) => (
                              <Cell
                                key={entry.status}
                                fill={STATUS_COLORS[entry.status] || '#64748b'}
                              />
                            ))}
                          </Pie>
                          <Tooltip contentStyle={TOOLTIP_STYLE} />
                        </PieChart>
                      </ResponsiveContainer>
                    </div>
                    <div className="space-y-2">
                      {verdictChartData.map((row) => (
                        <div
                          key={row.status}
                          className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs"
                        >
                          <div className="flex items-center gap-2">
                            <span
                              className="h-2.5 w-2.5 rounded-full"
                              style={{ backgroundColor: STATUS_COLORS[row.status] || '#64748b' }}
                            />
                            <span className="font-medium text-slate-200">{row.status}</span>
                          </div>
                          <div className="flex items-center gap-2 font-mono">
                            <span className="font-semibold text-white">{row.count}</span>
                            <span className="text-slate-400">({row.percentage}%)</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </section>

                {/* Chart 3: 14-Day Submission Trend */}
                <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
                  <div className="mb-4">
                    <h2 className="text-sm font-bold text-white">14-Day Submission Trend</h2>
                    <p className="text-xs text-slate-400">
                      Daily total submissions vs. confirmed scams over the trailing 14 days
                    </p>
                  </div>
                  <div className="h-64 w-full min-w-0">
                    <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                      <AreaChart data={dailyTrendData} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                        <defs>
                          <linearGradient id="zrTotalGrad" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.35} />
                            <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.02} />
                          </linearGradient>
                          <linearGradient id="zrConfGrad" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#fb7185" stopOpacity={0.35} />
                            <stop offset="95%" stopColor="#fb7185" stopOpacity={0.02} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis dataKey="dayLabel" stroke="#94a3b8" fontSize={11} />
                        <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={12} />
                        <Tooltip contentStyle={TOOLTIP_STYLE} />
                        <Area
                          type="monotone"
                          dataKey="total"
                          name="Total"
                          stroke="#22d3ee"
                          fill="url(#zrTotalGrad)"
                          strokeWidth={2}
                        />
                        <Area
                          type="monotone"
                          dataKey="confirmed"
                          name="Confirmed"
                          stroke="#fb7185"
                          fill="url(#zrConfGrad)"
                          strokeWidth={2}
                        />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </section>

                {/* Chart 4: Trending Attack Vectors */}
                <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
                  <div className="mb-4">
                    <h2 className="text-sm font-bold text-white">Trending Attack Vectors</h2>
                    <p className="text-xs text-slate-400">
                      Most frequent positive-impact red flags triggered across reports
                    </p>
                  </div>
                  {vectorChartData.length === 0 ? (
                    <div className="flex h-56 items-center justify-center rounded-xl border border-slate-800 bg-slate-950/60 text-xs text-slate-400">
                      No positive-impact risk vectors recorded yet.
                    </div>
                  ) : (
                    <div className="space-y-4">
                      <div className="h-52 w-full min-w-0">
                        <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                          <BarChart
                            data={vectorChartData}
                            layout="vertical"
                            margin={{ top: 4, right: 16, left: 10, bottom: 0 }}
                          >
                            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                            <XAxis type="number" allowDecimals={false} stroke="#94a3b8" fontSize={11} />
                            <YAxis
                              type="category"
                              dataKey="shortLabel"
                              width={140}
                              stroke="#cbd5e1"
                              fontSize={11}
                            />
                            <Tooltip contentStyle={TOOLTIP_STYLE} />
                            <Bar dataKey="count" name="Triggers" fill="#f97316" radius={[0, 6, 6, 0]} />
                          </BarChart>
                        </ResponsiveContainer>
                      </div>

                      <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                        {data.trending_vectors.slice(0, 6).map((vec) => (
                          <div
                            key={vec.vector_name}
                            className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 text-[11px]"
                          >
                            <span className="truncate font-medium text-slate-200" title={vec.vector_name}>
                              {vec.label}
                            </span>
                            <span className="ml-2 shrink-0 font-mono text-amber-300">
                              {vec.count}x (+{Number(vec.avg_impact).toFixed(2)})
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </section>
              </div>

              {/* Active Scam Waves Summary */}
              <section className="mt-6 rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
                <div className="mb-3 flex items-center gap-2">
                  <Flame className="h-4 w-4 text-amber-400" />
                  <h2 className="text-sm font-bold text-white">Active Scam Waves (Top Clusters)</h2>
                </div>
                {!data.top_waves || data.top_waves.length === 0 ? (
                  <p className="text-xs text-slate-400">
                    No multi-report scam waves detected in the recent corpus yet.
                  </p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-400">
                          <th className="pb-2 pr-4 font-semibold">Shared Indicator</th>
                          <th className="pb-2 pr-4 font-semibold">Cluster Type</th>
                          <th className="pb-2 pr-4 font-semibold">Reports</th>
                          <th className="pb-2 font-semibold">Latest Seen</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {data.top_waves.map((wave) => (
                          <tr key={wave.cluster_key}>
                            <td className="py-2.5 pr-4 font-mono text-amber-300">
                              {wave.indicator}
                            </td>
                            <td className="py-2.5 pr-4 uppercase text-slate-300">
                              {wave.cluster_type}
                            </td>
                            <td className="py-2.5 pr-4 font-semibold text-white">
                              {wave.match_count}
                            </td>
                            <td className="py-2.5 text-slate-400">
                              {wave.latest_seen_at
                                ? new Date(wave.latest_seen_at).toLocaleString()
                                : 'N/A'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          )}
        </>
      ) : null}
    </div>
  )
}
