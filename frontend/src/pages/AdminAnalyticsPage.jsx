import { useCallback, useEffect, useMemo, useState } from 'react'
import { AlertCircle, Loader2, RefreshCw } from 'lucide-react'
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
  { key: 'sms', label: 'SMS', color: '#64748b' },
  { key: 'email', label: 'Email', color: '#38bdf8' },
  { key: 'image', label: 'Image / QR', color: '#f87171' },
]

const STATUS_COLORS = {
  Confirmed: '#ef4444',
  'False Positive': '#10b981',
  'Under Review': '#f59e0b',
  'Auto-scored': '#22d3ee',
  Submitted: '#475569',
}

const TOOLTIP_STYLE = {
  backgroundColor: '#0B0E14',
  border: '1px solid #334155',
  borderRadius: '8px',
  color: '#f4f4f5',
  fontSize: '12px',
  fontFamily: '"IBM Plex Mono", monospace',
  boxShadow: '0 8px 24px rgba(0, 0, 0, 0.45)',
}

const AXIS_TICK = {
  fill: '#94a3b8',
  fontSize: 11,
  fontFamily: '"IBM Plex Mono", monospace',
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
      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-baseline gap-3">
          <h1 className="text-xl font-semibold tracking-tight text-white">Admin Analytics</h1>
          <span className="text-xs text-zinc-400">Submission telemetry and verdict accuracy</span>
        </div>

        <button
          type="button"
          onClick={loadAnalytics}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-[#12161F]/80 px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:border-slate-500 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {error && (
        <div
          role="alert"
          className="mb-5 flex items-start gap-2 rounded-lg border border-red-500/35 bg-red-500/10 px-3 py-2.5 text-xs text-red-300"
        >
          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
          <span>{error}</span>
        </div>
      )}

      {loading && !data ? (
        <div className="glass-panel flex min-h-[260px] items-center justify-center text-xs text-zinc-400">
          <Loader2 className="mr-2 h-4 w-4 animate-spin text-cyan-400" />
          Loading analytics...
        </div>
      ) : data ? (
        <>
          {/* Flat Hairline KPI Strip */}
          <div
            data-testid="admin-kpi-grid"
            className="glass-panel mb-5 grid grid-cols-2 divide-x divide-y divide-slate-800/80 overflow-hidden lg:grid-cols-4 lg:divide-y-0"
          >
            <div className="px-4 py-3.5">
              <p className="text-[11px] text-zinc-400">Total Submissions</p>
              <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-white">
                {data.total_reports}
              </p>
              <p className="mt-1 font-mono text-[11px] tabular-nums text-zinc-500">
                {data.reviewed_count} reviewed
              </p>
            </div>

            <div className="px-4 py-3.5">
              <p className="text-[11px] text-zinc-400">False-Positive Rate</p>
              <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-emerald-400">
                {fpRatePct}%
              </p>
              <p className="mt-1 font-mono text-[11px] tabular-nums text-zinc-500">
                {data.confirmed_count} conf / {data.false_positive_count} fp
              </p>
            </div>

            <div className="px-4 py-3.5">
              <p className="text-[11px] text-zinc-400">Average Risk Score</p>
              <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-red-400">
                {Number(data.average_risk_score || 0).toFixed(1)}
                <span className="ml-1 text-xs font-normal text-zinc-500">/ 100</span>
              </p>
              <p className="mt-1 font-mono text-[11px] tabular-nums text-zinc-500">
                {data.high_risk_count} high risk (&ge; 70)
              </p>
            </div>

            <div className="px-4 py-3.5">
              <p className="text-[11px] text-zinc-400">Pending Queue</p>
              <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-cyan-300">
                {data.pending_review_count}
              </p>
              <p className="mt-1 text-[11px] text-zinc-500">Auto-scored &amp; Under Review</p>
            </div>
          </div>

          {data.total_reports === 0 ? (
            <div className="glass-panel p-10 text-center text-[13px] text-zinc-300">
              No reports recorded yet. Submit a scan to populate telemetry charts.
            </div>
          ) : (
            <>
              {/* Charts Grid */}
              <div data-testid="admin-charts-grid" className="grid gap-5 lg:grid-cols-2">
                {/* Chart 1: Submission Volume by Channel */}
                <section className="glass-panel p-4 sm:p-5">
                  <div className="mb-4 flex items-baseline justify-between gap-2">
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
                      Volume by Channel
                    </h2>
                    <span className="text-[11px] text-zinc-500">All submissions</span>
                  </div>
                  <div className="h-60 w-full min-w-0">
                    <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                      <BarChart
                        data={channelChartData}
                        margin={{ top: 4, right: 8, left: -16, bottom: 0 }}
                      >
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                        <XAxis
                          dataKey="name"
                          tick={AXIS_TICK}
                          axisLine={{ stroke: '#334155' }}
                          tickLine={false}
                        />
                        <YAxis allowDecimals={false} tick={AXIS_TICK} axisLine={false} tickLine={false} />
                        <Tooltip
                          contentStyle={TOOLTIP_STYLE}
                          cursor={{ fill: 'rgba(148, 163, 184, 0.08)' }}
                        />
                        <Bar dataKey="count" name="Reports" radius={[4, 4, 0, 0]} maxBarSize={56}>
                          {channelChartData.map((entry) => (
                            <Cell key={entry.name} fill={entry.color} />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </section>

                {/* Chart 2: Verdict & Lifecycle Breakdown */}
                <section className="glass-panel p-4 sm:p-5">
                  <div className="mb-4 flex items-baseline justify-between gap-2">
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
                      Lifecycle Breakdown
                    </h2>
                    <span className="font-mono text-[11px] tabular-nums text-zinc-500">
                      n = {data.total_reports}
                    </span>
                  </div>
                  <div className="grid items-center gap-4 sm:grid-cols-[200px_1fr]">
                    <div className="h-52 w-full min-w-0">
                      <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                        <PieChart>
                          <Pie
                            data={activeVerdictSlices}
                            dataKey="count"
                            nameKey="status"
                            cx="50%"
                            cy="50%"
                            innerRadius={52}
                            outerRadius={78}
                            paddingAngle={2}
                            stroke="#0B0E14"
                            strokeWidth={2}
                          >
                            {activeVerdictSlices.map((entry) => (
                              <Cell
                                key={entry.status}
                                fill={STATUS_COLORS[entry.status] || '#475569'}
                              />
                            ))}
                          </Pie>
                          <Tooltip contentStyle={TOOLTIP_STYLE} />
                        </PieChart>
                      </ResponsiveContainer>
                    </div>
                    <div className="divide-y divide-slate-800/80 border-b border-t border-slate-800/80 text-xs">
                      {verdictChartData.map((row) => (
                        <div key={row.status} className="flex items-center justify-between py-2">
                          <div className="flex items-center gap-2">
                            <span
                              className="h-2 w-2 rounded-sm"
                              style={{ backgroundColor: STATUS_COLORS[row.status] || '#475569' }}
                            />
                            <span className="text-zinc-300">{row.status}</span>
                          </div>
                          <span className="font-mono tabular-nums text-zinc-100">
                            {row.count}{' '}
                            <span className="text-zinc-500">({row.percentage}%)</span>
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                </section>

                {/* Chart 3: 14-Day Submission Trend */}
                <section className="glass-panel p-4 sm:p-5">
                  <div className="mb-4 flex items-baseline justify-between gap-2">
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
                      14-Day Trend
                    </h2>
                    <span className="text-[11px] text-zinc-500">Total vs Confirmed</span>
                  </div>
                  <div className="h-60 w-full min-w-0">
                    <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                      <AreaChart
                        data={dailyTrendData}
                        margin={{ top: 4, right: 8, left: -16, bottom: 0 }}
                      >
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                        <XAxis
                          dataKey="dayLabel"
                          tick={AXIS_TICK}
                          axisLine={{ stroke: '#334155' }}
                          tickLine={false}
                        />
                        <YAxis allowDecimals={false} tick={AXIS_TICK} axisLine={false} tickLine={false} />
                        <Tooltip contentStyle={TOOLTIP_STYLE} />
                        <Area
                          type="monotone"
                          dataKey="total"
                          name="Total"
                          stroke="#22d3ee"
                          fill="#22d3ee"
                          fillOpacity={0.1}
                          strokeWidth={1.75}
                        />
                        <Area
                          type="monotone"
                          dataKey="confirmed"
                          name="Confirmed"
                          stroke="#f87171"
                          fill="#f87171"
                          fillOpacity={0.12}
                          strokeWidth={1.75}
                        />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </section>

                {/* Chart 4: Trending Attack Vectors */}
                <section className="glass-panel p-4 sm:p-5">
                  <div className="mb-4 flex items-baseline justify-between gap-2">
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
                      Trending Attack Vectors
                    </h2>
                    <span className="text-[11px] text-zinc-500">Positive risk signals</span>
                  </div>
                  {vectorChartData.length === 0 ? (
                    <div className="flex h-56 items-center justify-center border-t border-slate-800/80 text-xs text-zinc-500">
                      No positive-impact risk vectors recorded yet.
                    </div>
                  ) : (
                    <div className="space-y-4">
                      <div className="h-52 w-full min-w-0">
                        <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                          <BarChart
                            data={vectorChartData}
                            layout="vertical"
                            margin={{ top: 0, right: 12, left: 6, bottom: 0 }}
                          >
                            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                            <XAxis
                              type="number"
                              allowDecimals={false}
                              tick={AXIS_TICK}
                              axisLine={{ stroke: '#334155' }}
                              tickLine={false}
                            />
                            <YAxis
                              type="category"
                              dataKey="shortLabel"
                              width={140}
                              tick={{ fill: '#cbd5e1', fontSize: 11 }}
                              axisLine={false}
                              tickLine={false}
                            />
                            <Tooltip
                              contentStyle={TOOLTIP_STYLE}
                              cursor={{ fill: 'rgba(148, 163, 184, 0.08)' }}
                            />
                            <Bar
                              dataKey="count"
                              name="Triggers"
                              fill="#d97706"
                              radius={[0, 4, 4, 0]}
                              maxBarSize={18}
                            />
                          </BarChart>
                        </ResponsiveContainer>
                      </div>

                      <div className="grid grid-cols-1 gap-x-6 border-t border-slate-800/80 pt-2 text-[11px] sm:grid-cols-2">
                        {data.trending_vectors.slice(0, 6).map((vec) => (
                          <div
                            key={vec.vector_name}
                            className="flex items-center justify-between border-b border-slate-800/80 py-1.5"
                          >
                            <span className="truncate text-zinc-300" title={vec.vector_name}>
                              {vec.label}
                            </span>
                            <span className="ml-2 shrink-0 font-mono tabular-nums text-amber-300">
                              {vec.count}x (+{Number(vec.avg_impact).toFixed(2)})
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </section>
              </div>

              {/* Active Scam Waves Table */}
              <section className="glass-panel mt-5 overflow-hidden">
                <div className="border-b border-slate-800/80 px-4 py-3 sm:px-5">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
                    Active Scam Waves
                  </h2>
                </div>
                {!data.top_waves || data.top_waves.length === 0 ? (
                  <p className="px-4 py-6 text-xs text-zinc-500 sm:px-5">
                    No multi-report scam waves detected in the recent corpus yet.
                  </p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-slate-800/80 bg-[#0B0E14]/60 text-[11px] uppercase tracking-wider text-zinc-500">
                          <th className="py-2 pl-5 pr-4 font-medium">Shared Indicator</th>
                          <th className="px-4 py-2 font-medium">Type</th>
                          <th className="px-4 py-2 font-medium">Reports</th>
                          <th className="py-2 pl-4 pr-5 font-medium">Latest Seen</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {data.top_waves.map((wave) => (
                          <tr key={wave.cluster_key} className="hover:bg-slate-800/30">
                            <td className="py-2.5 pl-5 pr-4 font-mono text-amber-300">
                              {wave.indicator}
                            </td>
                            <td className="px-4 py-2.5 font-mono uppercase text-zinc-300">
                              {wave.cluster_type}
                            </td>
                            <td className="px-4 py-2.5 font-mono font-medium tabular-nums text-zinc-100">
                              {wave.match_count}
                            </td>
                            <td className="py-2.5 pl-4 pr-5 font-mono tabular-nums text-zinc-500">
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
