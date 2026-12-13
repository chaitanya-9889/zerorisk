import {
  BarChart3,
  ClipboardCheck,
  FileSearch,
  Globe,
  LogOut,
  ScanSearch,
  ShieldAlert,
} from 'lucide-react'
import { Link, NavLink, useNavigate } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'

const ROLE_BADGE_STYLES = {
  User: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
  Analyst: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  Admin: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
}

export default function Navbar() {
  const { user, isAuthenticated, logout } = useAuth()
  const navigate = useNavigate()

  const handleLogout = () => {
    logout()
    navigate('/login')
  }

  const navLinkClass = ({ isActive }) =>
    `inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition ${
      isActive
        ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/30'
        : 'text-slate-300 hover:bg-slate-800/80 hover:text-white'
    }`

  const isAnalystOrAdmin = user?.role === 'Analyst' || user?.role === 'Admin'
  const isAdmin = user?.role === 'Admin'

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur-md">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
        <div className="flex items-center gap-6">
          <Link to={isAuthenticated ? '/scan' : '/login'} className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-cyan-500 to-blue-600 shadow-lg shadow-cyan-500/20">
              <ShieldAlert className="h-5 w-5 text-white" />
            </div>
            <div>
              <span className="text-base font-bold tracking-tight text-white">ZeroRisk</span>
              <span className="ml-2 hidden rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400 sm:inline-block">
                Threat Portal
              </span>
            </div>
          </Link>

          <nav className="flex flex-wrap items-center gap-1.5">
            {isAuthenticated && (
              <>
                <NavLink to="/scan" className={navLinkClass}>
                  <ScanSearch className="h-4 w-4" />
                  <span>Scan</span>
                </NavLink>
                <NavLink to="/my-reports" className={navLinkClass}>
                  <FileSearch className="h-4 w-4" />
                  <span>My Reports</span>
                </NavLink>
              </>
            )}

            <NavLink to="/feed" className={navLinkClass}>
              <Globe className="h-4 w-4" />
              <span>Community Feed</span>
            </NavLink>

            {isAuthenticated && isAnalystOrAdmin && (
              <NavLink to="/analyst" className={navLinkClass}>
                <ClipboardCheck className="h-4 w-4" />
                <span>Analyst Queue</span>
              </NavLink>
            )}

            {isAuthenticated && isAdmin && (
              <span
                title="Admin Analytics launches in Weeks 11-12"
                className="inline-flex cursor-not-allowed items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium text-rose-400/60"
              >
                <BarChart3 className="h-3.5 w-3.5" />
                <span>Admin Analytics</span>
                <span className="rounded bg-rose-500/10 px-1.5 py-0.5 text-[10px] text-rose-300/70">
                  Next Sprint
                </span>
              </span>
            )}
          </nav>
        </div>

        <div className="flex items-center gap-3">
          {isAuthenticated && user ? (
            <>
              <div className="hidden items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/80 px-3 py-1.5 sm:flex">
                <span className="max-w-[200px] truncate text-xs text-slate-300">{user.email}</span>
                <span
                  className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${
                    ROLE_BADGE_STYLES[user.role] || ROLE_BADGE_STYLES.User
                  }`}
                >
                  {user.role}
                </span>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-rose-500/50 hover:bg-rose-500/10 hover:text-rose-200"
              >
                <LogOut className="h-3.5 w-3.5" />
                <span>Logout</span>
              </button>
            </>
          ) : (
            <div className="flex items-center gap-2">
              <Link
                to="/login"
                className="rounded-lg px-3 py-1.5 text-sm font-medium text-slate-300 transition hover:bg-slate-800 hover:text-white"
              >
                Sign In
              </Link>
              <Link
                to="/register"
                className="rounded-lg bg-cyan-500 px-3.5 py-1.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400"
              >
                Create Account
              </Link>
            </div>
          )}
        </div>
      </div>
    </header>
  )
}
