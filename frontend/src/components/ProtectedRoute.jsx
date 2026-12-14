import { Loader2, ShieldAlert } from 'lucide-react'
import { Link, Navigate, useLocation } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'

export default function ProtectedRoute({ children, allowedRoles = null }) {
  const { user, isAuthenticated, loading } = useAuth()
  const location = useLocation()

  if (loading) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <div className="flex items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/70 px-5 py-3 text-sm text-slate-300">
          <Loader2 className="h-4 w-4 animate-spin text-cyan-400" />
          <span>Verifying session...</span>
        </div>
      </div>
    )
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" replace state={{ from: location }} />
  }

  if (Array.isArray(allowedRoles) && allowedRoles.length > 0 && !allowedRoles.includes(user?.role)) {
    return (
      <div className="mx-auto flex min-h-[60vh] max-w-lg items-center justify-center px-4 py-12">
        <div
          data-testid="access-denied-card"
          className="w-full rounded-2xl border border-rose-500/30 bg-slate-900/80 p-6 text-center shadow-2xl shadow-black/40"
        >
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-rose-500/30 bg-rose-500/10 text-rose-400">
            <ShieldAlert className="h-6 w-6" />
          </div>
          <h1 className="mt-4 text-lg font-bold text-white">Access Restricted (403)</h1>
          <p className="mt-2 text-sm text-slate-400">
            This workspace requires <span className="font-semibold text-amber-300">{allowedRoles.join(' or ')}</span>{' '}
            privileges. Your account role is <span className="font-semibold text-cyan-300">{user?.role || 'User'}</span>.
          </p>
          <div className="mt-5 flex flex-wrap justify-center gap-3">
            <Link
              to="/scan"
              className="rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400"
            >
              Back to Threat Scanner
            </Link>
            <Link
              to="/feed"
              className="rounded-xl border border-slate-700 bg-slate-950 px-4 py-2 text-xs font-semibold text-slate-200 transition hover:border-slate-500 hover:text-white"
            >
              View Public Scam Feed
            </Link>
          </div>
        </div>
      </div>
    )
  }

  return children
}
