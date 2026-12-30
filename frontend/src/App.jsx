import { lazy, Suspense } from 'react'
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import Navbar from './components/Navbar'
import ProtectedRoute from './components/ProtectedRoute'
import { AuthProvider } from './context/AuthContext'
import LoginPage from './pages/LoginPage'
import RegisterPage from './pages/RegisterPage'
import ScanPage from './pages/ScanPage'

const AdminAnalyticsPage = lazy(() => import('./pages/AdminAnalyticsPage'))
const AnalystQueuePage = lazy(() => import('./pages/AnalystQueuePage'))
const CommunityFeedPage = lazy(() => import('./pages/CommunityFeedPage'))
const MyReportsPage = lazy(() => import('./pages/MyReportsPage'))

function AppShell() {
  const { pathname } = useLocation()
  const isAuthPage = pathname === '/login' || pathname === '/register'

  return (
    <div className={`min-h-screen text-zinc-100 ${isAuthPage ? '' : 'obsidian-dot-grid'}`}>
      <Navbar />
      <main>
        <Suspense fallback={<p className="p-8 text-center text-zinc-400">Loading…</p>}>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/feed" element={<CommunityFeedPage />} />
          <Route
            path="/scan"
            element={
              <ProtectedRoute>
                <ScanPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/my-reports"
            element={
              <ProtectedRoute>
                <MyReportsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/analyst"
            element={
              <ProtectedRoute allowedRoles={['Analyst', 'Admin']}>
                <AnalystQueuePage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/admin"
            element={
              <ProtectedRoute allowedRoles={['Admin']}>
                <AdminAnalyticsPage />
              </ProtectedRoute>
            }
          />
          <Route path="*" element={<Navigate to="/scan" replace />} />
        </Routes>
        </Suspense>
      </main>
    </div>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <AppShell />
      </AuthProvider>
    </BrowserRouter>
  )
}
