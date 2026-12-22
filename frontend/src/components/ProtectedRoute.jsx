import { Loader2, ShieldAlert } from 'lucide-react'
import { Link, Navigate, useLocation } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'

export default function ProtectedRoute({ children, allowedRoles = null }) {
  const { user, isAuthenticated, loading } = useAuth()
  const location = useLocation()

  if (loading) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center px-4">
        <div className="glass-panel flex items-center gap-2.5 px-4 py-2.5 text-[13px] text-zinc-300">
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
      <div className="mx-auto flex min-h-[60vh] max-w-md items-center justify-center px-4 py-12">
        <div data-testid="access-denied-card" className="glass-panel w-full p-6">
          <div className="flex items-center gap-2.5 text-red-400">
            <ShieldAlert className="h-5 w-5 shrink-0" />
            <h1 className="text-base font-semibold text-zinc-100">Access Restricted (403)</h1>
          </div>
          <p className="mt-3 text-[13px] leading-relaxed text-zinc-400">
            This workspace requires{' '}
            <span className="font-medium text-zinc-100">{allowedRoles.join(' or ')}</span>{' '}
            privileges. Signed in as{' '}
            <span className="font-mono text-xs text-cyan-300">{user?.role || 'User'}</span>.
          </p>
          <div className="mt-5 flex flex-wrap gap-2">
            <Link
              to="/scan"
              className="rounded-lg bg-cyan-400 px-3.5 py-2 text-xs font-semibold text-zinc-950 transition-colors hover:bg-cyan-300"
            >
              Back to Scanner
            </Link>
            <Link
              to="/feed"
              className="rounded-lg border border-slate-700/80 bg-[#12161F]/80 px-3.5 py-2 text-xs font-medium text-zinc-200 transition-colors hover:border-slate-500"
            >
              Community Feed
            </Link>
          </div>
        </div>
      </div>
    )
  }

  return children
}
