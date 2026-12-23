import { LogOut } from 'lucide-react'
import { Link, NavLink, useNavigate } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'
import ZeroRiskLogo from './ZeroRiskLogo'

export default function Navbar() {
  const { user, isAuthenticated, logout } = useAuth()
  const navigate = useNavigate()

  const handleLogout = () => {
    logout()
    navigate('/login')
  }

  const navLinkClass = ({ isActive }) =>
    `inline-flex items-center whitespace-nowrap rounded-full px-3.5 py-1 text-[13px] font-medium transition-colors ${
      isActive
        ? 'border border-cyan-400/60 bg-cyan-400/10 text-cyan-300'
        : 'border border-transparent text-zinc-400 hover:text-zinc-100'
    }`

  const isAnalystOrAdmin = user?.role === 'Analyst' || user?.role === 'Admin'
  const isAdmin = user?.role === 'Admin'

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#0B0E14]/85 backdrop-blur-md">
      <div className="mx-auto flex h-14 max-w-7xl items-center justify-between gap-4 px-4 sm:px-6">
        <div className="flex min-w-0 items-center gap-5">
          <Link to={isAuthenticated ? '/scan' : '/login'} className="shrink-0">
            <ZeroRiskLogo size={32} iconClassName="h-8 w-8" showWordmark />
          </Link>

          <nav className="flex items-center gap-1 overflow-x-auto" aria-label="Primary">
            {isAuthenticated && (
              <>
                <NavLink to="/scan" className={navLinkClass}>
                  Scan
                </NavLink>
                <NavLink to="/my-reports" className={navLinkClass}>
                  My Reports
                </NavLink>
              </>
            )}

            <NavLink to="/feed" className={navLinkClass}>
              Community Feed
            </NavLink>

            {isAuthenticated && isAnalystOrAdmin && (
              <NavLink to="/analyst" className={navLinkClass}>
                Analyst Queue
              </NavLink>
            )}

            {isAuthenticated && isAdmin && (
              <NavLink to="/admin" className={navLinkClass}>
                Admin Analytics
              </NavLink>
            )}
          </nav>
        </div>

        <div className="flex shrink-0 items-center gap-3">
          {isAuthenticated && user ? (
            <>
              <div className="hidden items-center gap-2 md:flex">
                <span className="max-w-[200px] truncate font-mono text-xs text-zinc-400">
                  {user.email}
                </span>
                <span className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-xs font-medium text-cyan-300">
                  {user.role}
                </span>
              </div>
              <button
                type="button"
                data-testid="nav-logout-btn"
                onClick={handleLogout}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900/60 px-2.5 py-1.5 text-xs font-medium text-zinc-300 transition-colors hover:border-red-500/70 hover:bg-red-500/15 hover:text-red-400"
              >
                <LogOut className="h-3.5 w-3.5" />
                <span>Logout</span>
              </button>
            </>
          ) : (
            <div className="flex items-center gap-2">
              <NavLink to="/login" className={navLinkClass}>
                Sign In
              </NavLink>
              <Link
                to="/register"
                className="rounded-lg border border-slate-700/80 bg-slate-900/70 px-3.5 py-1.5 text-[13px] font-medium text-zinc-100 transition-colors hover:border-slate-500"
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
