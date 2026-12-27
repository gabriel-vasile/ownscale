import { Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { AuthProvider } from './auth'
import { useAuth } from './authContext'
import Layout from './Layout'
import ConfirmProvider from './components/ConfirmProvider'
import Login from './pages/Login'
import Signup from './pages/Signup'
import Machines from './pages/Machines'
import MachineDetail from './pages/MachineDetail'
import SSH from './pages/SSH'
import Users from './pages/Users'
import Invitations from './pages/Invitations'
import AccessControl from './pages/AccessControl'
import AuthRestrictions from './pages/AuthRestrictions'
import DNS from './pages/DNS'
import Funnel from './pages/Funnel'
import PreAuthKeys from './pages/PreAuthKeys'
import UserSettings from './pages/UserSettings'
import AcceptInvite from './pages/AcceptInvite'
import JoinOrganization from './pages/JoinOrganization'
import PendingApproval from './pages/PendingApproval'
import Suspended from './pages/Suspended'
import { PageSpinner } from './components/ui'
import NotFound from './pages/NotFound'

function RequireAuth({ children }: { children: React.ReactElement }) {
  const { user, loading } = useAuth()
  const location = useLocation()
  if (loading) {
    return <PageSpinner fullScreen />
  }
  if (!user) {
    const next = encodeURIComponent(location.pathname + location.search)
    return <Navigate to={`/login?next=${next}`} replace />
  }
  if (user.Suspended) {
    return <Suspended />
  }
  if (user.PendingApproval) {
    return <PendingApproval />
  }
  return children
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/signup" element={<Signup />} />
      <Route path="/invite/:token" element={<AcceptInvite />} />
      <Route path="/join" element={<JoinOrganization />} />
      <Route
        path="/"
        element={
          <RequireAuth>
            <Layout />
          </RequireAuth>
        }
      >
        <Route index element={<Navigate to="/devices" replace />} />
        <Route path="devices" element={<Machines />} />
        <Route path="devices/:ip" element={<MachineDetail />} />
        <Route path="devices/:id/ssh" element={<SSH />} />
        <Route path="users" element={<Users />} />
        <Route path="invitations" element={<Invitations />} />
        <Route path="access-control" element={<AccessControl />} />
        <Route path="auth-restrictions" element={<AuthRestrictions />} />
        <Route path="dns" element={<DNS />} />
        <Route path="funnels" element={<Funnel />} />

        <Route path="pre-auth-keys" element={<PreAuthKeys />} />
        <Route path="user-settings" element={<UserSettings />} />
      </Route>
      <Route path="*" element={<NotFound />} />
    </Routes>
  )
}

export default function App() {
  return (
    <AuthProvider>
      <ConfirmProvider>
        <AppRoutes />
      </ConfirmProvider>
    </AuthProvider>
  )
}
