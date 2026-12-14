import { useEffect, useMemo, useState } from 'react'
import {
  AlertCircle,
  ChevronRight,
  Clock,
  FileSearch,
  Link2,
  Loader2,
  Mail,
  MessageSquare,
  QrCode,
  RefreshCw,
  Search,
} from 'lucide-react'
import { Link } from 'react-router-dom'
import apiClient, { extractApiError } from '../api/client'
import RiskCard from '../components/RiskCard'

const CHANNEL_FILTERS = [
  { id: 'all', label: 'All Channels' },
  { id: 'url', label: 'URL' },
  { id: 'sms', label: 'SMS' },
  { id: 'email', label: 'Email' },
  { id: 'image', label: 'Image / QR' },
]

const STATUS_FILTERS = ['All', 'Auto-scored', 'Under Review', 'Confirmed', 'False Positive']

const STATUS_STYLES = {
  Submitted: 'border-slate-700 bg-slate-800 text-slate-300',
  'Auto-scored': 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
  'Under Review': 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  Confirmed: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  'False Positive': 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
}

const CHANNEL_ICONS = {
  url: Link2,
  sms: MessageSquare,
  email: Mail,
  image: QrCode,
}

const CHANNEL_LABELS = {
  url: 'URL',
  sms: 'SMS',
  email: 'Email',
  image: 'Image / QR',
}

function scoreColorClass(score) {
  if (score >= 70) return 'border-rose-500/40 bg-rose-500/15 text-rose-300'
  if (score >= 30) return 'border-amber-500/40 bg-amber-500/15 text-amber-300'
  return 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
}

function fetchMyReportsRequest() {
  return apiClient.get('/reports/my', {
    params: { limit: 50, offset: 0 },
  })
}

export default function MyReportsPage() {
  const [reports, setReports] = useState([])
  const [total, setTotal] = useState(0)
  const [loadingList, setLoadingList] = useState(true)
  const [listError, setListError] = useState('')

  const [channelFilter, setChannelFilter] = useState('all')
  const [statusFilter, setStatusFilter] = useState('All')
  const [searchQuery, setSearchQuery] = useState('')

  const [selectedId, setSelectedId] = useState(null)
  const [selectedDetail, setSelectedDetail] = useState(null)
  const [loadingDetail, setLoadingDetail] = useState(false)
  const [detailError, setDetailError] = useState('')

  useEffect(() => {
    let cancelled = false
    fetchMyReportsRequest()
      .then((response) => {
        if (cancelled) return
        setReports(response.data?.items || [])
        setTotal(response.data?.total ?? 0)
        setListError('')
      })
      .catch((err) => {
        if (cancelled) return
        setListError(extractApiError(err, 'Failed to load your submitted reports.'))
      })
      .finally(() => {
        if (!cancelled) {
          setLoadingList(false)
        }
      })
    return () => {
      cancelled = true
    }
  }, [])

  const handleRefresh = async () => {
    setLoadingList(true)
    setListError('')
    try {
      const response = await fetchMyReportsRequest()
      setReports(response.data?.items || [])
      setTotal(response.data?.total ?? 0)
    } catch (err) {
      setListError(extractApiError(err, 'Failed to load your submitted reports.'))
    } finally {
      setLoadingList(false)
    }
  }

  const handleSelectReport = async (reportId) => {
    setSelectedId(reportId)
    setLoadingDetail(true)
    setDetailError('')
    try {
      const response = await apiClient.get(`/reports/${reportId}`)
      setSelectedDetail(response.data)
    } catch (err) {
      setSelectedDetail(null)
      setDetailError(extractApiError(err, 'Unable to load report details.'))
    } finally {
      setLoadingDetail(false)
    }
  }

  const filteredReports = useMemo(() => {
    const query = searchQuery.trim().toLowerCase()
    return reports.filter((item) => {
      if (channelFilter !== 'all' && item.channel !== channelFilter) return false
      if (statusFilter !== 'All' && item.status !== statusFilter) return false
      if (query && !item.content.toLowerCase().includes(query)) return false
      return true
    })
  }, [reports, channelFilter, statusFilter, searchQuery])

  const highRiskCount = useMemo(
    () => reports.filter((r) => Number(r.risk_score ?? 0) >= 70).length,
    [reports],
  )
  const confirmedCount = useMemo(
    () => reports.filter((r) => r.status === 'Confirmed').length,
    [reports],
  )

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
      {/* Header */}
      <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-semibold text-cyan-300">
            <FileSearch className="h-3.5 w-3.5" />
            <span>Personal Scan History</span>
          </div>
          <h1 className="mt-3 text-2xl font-bold tracking-tight text-white sm:text-3xl">
            My Submitted Reports
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Click any report to inspect its full Explainable Risk Card and WHOIS metadata.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={handleRefresh}
            disabled={loadingList}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-semibold text-slate-200 transition hover:border-slate-500 hover:text-white disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingList ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          <Link
            to="/scan"
            className="rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400"
          >
            + New Scan
          </Link>
        </div>
      </div>

      {/* Quick Stats */}
      <div className="mb-6 grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs text-slate-400">Total Reports</p>
          <p className="mt-1 text-2xl font-bold text-white">{total}</p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs text-slate-400">High Risk (&ge; 70)</p>
          <p className="mt-1 text-2xl font-bold text-rose-400">{highRiskCount}</p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs text-slate-400">Confirmed Scams</p>
          <p className="mt-1 text-2xl font-bold text-amber-300">{confirmedCount}</p>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="mb-5 space-y-3 rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5">
            {CHANNEL_FILTERS.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setChannelFilter(item.id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                  channelFilter === item.id
                    ? 'bg-cyan-500 text-slate-950'
                    : 'bg-slate-950 text-slate-400 hover:text-white'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          <div className="relative w-full sm:w-64">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter by URL or message text..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 border-t border-slate-800 pt-3">
          <span className="mr-1 text-xs text-slate-500">Status:</span>
          {STATUS_FILTERS.map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => setStatusFilter(st)}
              className={`rounded-full border px-2.5 py-1 text-[11px] font-semibold transition ${
                statusFilter === st
                  ? 'border-cyan-400 bg-cyan-500/15 text-cyan-300'
                  : 'border-slate-700 bg-slate-950 text-slate-400 hover:text-white'
              }`}
            >
              {st}
            </button>
          ))}
        </div>
      </div>

      {listError && (
        <div
          role="alert"
          className="mb-5 flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-200"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{listError}</span>
        </div>
      )}

      {/* Report List */}
      {loadingList ? (
        <div className="flex items-center justify-center rounded-2xl border border-slate-800 bg-slate-900/60 py-16 text-sm text-slate-400">
          <Loader2 className="mr-2.5 h-5 w-5 animate-spin text-cyan-400" />
          Loading your reports...
        </div>
      ) : filteredReports.length === 0 ? (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-10 text-center">
          <p className="text-sm font-medium text-slate-300">
            {reports.length === 0
              ? 'You have not submitted any reports yet.'
              : 'No reports match the current filters.'}
          </p>
          {reports.length === 0 && (
            <Link
              to="/scan"
              className="mt-4 inline-flex rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
            >
              Run your first scan
            </Link>
          )}
        </div>
      ) : (
        <div className="space-y-2.5">
          {filteredReports.map((item) => {
            const Icon = CHANNEL_ICONS[item.channel] || Link2
            const score = Math.round(Number(item.risk_score ?? 0))
            const isSelected = selectedId === item.id
            const topFlag = item.risk_features?.[0]?.description

            return (
              <button
                key={item.id}
                type="button"
                data-testid="my-report-item"
                onClick={() => handleSelectReport(item.id)}
                className={`flex w-full items-center justify-between gap-4 rounded-xl border p-4 text-left transition ${
                  isSelected
                    ? 'border-cyan-500/60 bg-cyan-500/10'
                    : 'border-slate-800 bg-slate-900/70 hover:border-slate-700 hover:bg-slate-900'
                }`}
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1 rounded bg-slate-800 px-2 py-0.5 text-[11px] font-semibold uppercase text-slate-200">
                      <Icon className="h-3 w-3 text-cyan-400" />
                      {CHANNEL_LABELS[item.channel] || item.channel}
                    </span>
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${
                        STATUS_STYLES[item.status] || STATUS_STYLES.Submitted
                      }`}
                    >
                      {item.status}
                    </span>
                    <span className="inline-flex items-center gap-1 text-[11px] text-slate-500">
                      <Clock className="h-3 w-3" />
                      {new Date(item.created_at).toLocaleString()}
                    </span>
                  </div>

                  <p className="mt-2 truncate font-mono text-xs text-slate-200">{item.content}</p>
                  {topFlag && <p className="mt-1 truncate text-xs text-slate-400">{topFlag}</p>}
                </div>

                <div className="flex shrink-0 items-center gap-3">
                  <span
                    className={`rounded-xl border px-3 py-1.5 text-sm font-bold ${scoreColorClass(
                      score,
                    )}`}
                  >
                    {score}
                    <span className="text-[10px] font-normal opacity-75">/100</span>
                  </span>
                  <ChevronRight className="h-4 w-4 text-slate-500" />
                </div>
              </button>
            )
          })}
        </div>
      )}

      {/* Detail Panel / Drawer */}
      {selectedId !== null && (
        <div className="mt-8" aria-label="Selected Report Details">
          {loadingDetail ? (
            <div className="flex items-center justify-center rounded-2xl border border-slate-800 bg-slate-900/80 py-12 text-sm text-slate-300">
              <Loader2 className="mr-2.5 h-5 w-5 animate-spin text-cyan-400" />
              Fetching full Risk Card &amp; WHOIS details...
            </div>
          ) : detailError ? (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-200"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <span>{detailError}</span>
            </div>
          ) : (
            <RiskCard
              report={selectedDetail}
              onClose={() => {
                setSelectedId(null)
                setSelectedDetail(null)
              }}
            />
          )}
        </div>
      )}
    </div>
  )
}
