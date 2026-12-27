// api client: thin wrapper around fetch() for the Ownscale console's JSON API.
// All calls are same-origin and rely on the session cookie set by the
// server-driven OAuth flow (see /auth/{provider}).

import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
  AuthenticationResponseJSON,
} from '@simplewebauthn/browser'

export interface User {
  ID: string
  OrganizationID: string
  Provider: string
  ProviderUserID: string
  Email: string
  Name: string
  AvatarUrl: string
  CreatedAt: string
  UpdatedAt: string
  Role: string
  // The company domain the user's login proves, '' if none.
  JoinKey: string
  // Non-zero while the user waits for a manager to approve them.
  PendingApproval: number
  // Non-zero while the user is suspended.
  Suspended: number
}

// isPasskeyEmail reports whether email is the synthetic address a passkey
// account carries instead of a real one (see handlers.passkeyEmail), which
// shouldn't be shown to the user.
export function isPasskeyEmail(email: string): boolean {
  return email.endsWith('@passkey')
}

// displayName is how a user should be labelled in the UI: their name, or
// their email when they have no name (and it isn't the synthetic passkey one).
export function displayName(user: Pick<User, 'Name' | 'Email'>): string {
  if (user.Name) return user.Name
  return isPasskeyEmail(user.Email) ? '' : user.Email
}

// loginServerURL is the URL Tailscale clients pass to --login-server. The
// console and the org's domain share a scheme, so it follows the page's.
export function loginServerURL(org: Pick<Organization, 'Domain'>): string {
  return `${window.location.protocol}//${org.Domain}`
}

export interface Organization {
  ID: string
  Domain: string
  CreatedAt: string
  // The state of the org's headscale: 'update_pending' while a settings save
  // restarts it, 'sleeping' when it was stopped while unused (it starts on
  // next use), 'unavailable' when it failed to start, stopped, or lost its
  // database.
  Status: 'active' | 'update_pending' | 'sleeping' | 'unavailable'
}

// AssignableUser is an organization member the caller may register machines
// and create keys for. id is the member's Ownscale user ID.
export interface AssignableUser {
  id: string
  name: string
  email: string
}

export interface HeadscaleUser {
  id: string
  name: string
  displayName: string
  email: string
  createdAt: string
}

export interface Machine {
  id: string
  machineKey: string
  nodeKey: string
  ipAddresses: string[]
  name: string
  givenName: string
  user: HeadscaleUser | null
  lastSeen: string | null
  expiry: string | null
  // expired is whether expiry has passed by the server's clock.
  expired: boolean
  // approved is false while the machine is paused because its owner is suspended.
  approved: boolean
  createdAt: string
  registerMethod: string
  online: boolean
  // ephemeral is whether headscale removes the machine soon after it disconnects.
  ephemeral: boolean
  tags: string[] | null
  approvedRoutes: string[] | null
  availableRoutes: string[] | null
  subnetRoutes: string[] | null
  internal: boolean
  // sshNode is whether the machine is a browser SSH session's node.
  sshNode: boolean
  // canEdit is whether the caller may manage this machine.
  canEdit: boolean
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

// Dispatched on any 401 other than /api/session itself, so AuthProvider can
// clear the stale session and let the router redirect to /login instead of
// leaving the current page stuck showing a raw "unauthorized" error.
export const UNAUTHORIZED_EVENT = 'ownscale:unauthorized'

// errorMessage returns the message to show for err.
export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  // Spread init first: its own headers would otherwise replace the merged ones.
  const headers = new Headers(init?.body ? { 'Content-Type': 'application/json' } : undefined)
  new Headers(init?.headers).forEach((value, key) => headers.set(key, value))
  const res = await fetch(path, { ...init, credentials: 'same-origin', headers })
  if (res.status === 204) {
    return undefined as T
  }
  const body = await res.json().catch(() => ({}))
  if (!res.ok) {
    if (res.status === 401 && path !== '/api/session') {
      window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT))
    }
    throw new ApiError(res.status, body?.error ?? res.statusText)
  }
  return body as T
}

export function getSession() {
  return request<{ user: User; organization: Organization | null; version: string }>('/api/session')
}

export interface AuthProviders {
  oidc: boolean
  google: boolean
  microsoft: boolean
  github: boolean
  passkey: boolean
}

// getAuthProviders reports which upstream login providers are configured,
// so the login page can grey out buttons for ones that aren't (see
// handlers.AuthProviders). Public: called before the user is signed in.
export function getAuthProviders() {
  return request<AuthProviders>('/api/auth/providers')
}

export function logout() {
  return request<void>('/api/logout', { method: 'POST' })
}

export interface MachinesResponse {
  machines: Machine[]
  users: HeadscaleUser[]
  // The members the caller may register machines for.
  assignableUsers: AssignableUser[]
  total: number
  // False for members, who may only manage their own machines.
  canManage: boolean
}

// sshLogoutSettlesAt is when the browser SSH page's last logout should have
// reached headscale, which then deletes its ephemeral node. The wasm
// client's logout is fire-and-forget, so listings wait until then instead of
// showing the node.
// This is needed to avoid showing the already deleted ephemeral node created
// by the browser ssh page when navigating away from it.
let sshLogoutSettlesAt = 0

// noteSSHLogout records that the browser SSH page just logged out.
export function noteSSHLogout() {
  sshLogoutSettlesAt = Date.now() + 1000
}

export async function listMachines(
  params: { q?: string; user?: string; status?: string },
  signal?: AbortSignal,
) {
  const wait = sshLogoutSettlesAt - Date.now()
  if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait))
  const qs = new URLSearchParams()
  if (params.q) qs.set('q', params.q)
  if (params.user) qs.set('user', params.user)
  if (params.status) qs.set('status', params.status)
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return request<MachinesResponse>(`/api/machines${suffix}`, { signal })
}

export interface DeviceInfo {
  os: string
  clientVersion: string
  hostname: string
  updateAvailable: boolean
}

export interface MachineDetailResponse {
  machine: Machine
  deviceInfo: DeviceInfo
  // fullDomain is empty when MagicDNS is off.
  fullDomain: string
  // canManage is whether the caller may change the machine's tags and routes.
  canManage: boolean
}

export function getMachineByIP(ip: string, signal?: AbortSignal) {
  return request<MachineDetailResponse>(`/api/machines/by-ip/${encodeURIComponent(ip)}`, { signal })
}

export function registerMachine(memberId: string, key: string) {
  return request<{ machine: Machine }>('/api/machines/register', {
    method: 'POST',
    body: JSON.stringify({ memberId, key }),
  })
}

export function renameMachine(id: string, name: string) {
  return request<{ ok: boolean }>(`/api/machines/${id}/rename`, {
    method: 'POST',
    body: JSON.stringify({ name }),
  })
}

export function setMachineTags(id: string, tags: string[]) {
  return request<{ ok: boolean }>(`/api/machines/${id}/tags`, {
    method: 'POST',
    body: JSON.stringify({ tags }),
  })
}

// isExitRoute reports whether route is one of the two default routes a
// machine advertises to act as an exit node.
export function isExitRoute(route: string): boolean {
  return route === '0.0.0.0/0' || route === '::/0'
}

// RouteStatus is whether a machine advertises a kind of route and, if it
// does, whether those routes have been approved.
export type RouteStatus = 'none' | 'awaiting' | 'approved'

// exitNodeStatus reports whether m advertises itself as an exit node and,
// if so, whether that has been approved.
export function exitNodeStatus(m: Machine): RouteStatus {
  if (!(m.availableRoutes ?? []).some(isExitRoute)) return 'none'
  return (m.approvedRoutes ?? []).some(isExitRoute) ? 'approved' : 'awaiting'
}

// subnetRouterStatus reports whether m advertises subnet routes and, if so,
// whether all of them have been approved.
export function subnetRouterStatus(m: Machine): RouteStatus {
  const subnets = (m.availableRoutes ?? []).filter((r) => !isExitRoute(r))
  if (subnets.length === 0) return 'none'
  const approved = m.approvedRoutes ?? []
  return subnets.every((r) => approved.includes(r)) ? 'approved' : 'awaiting'
}

export function setMachineRoutes(id: string, routes: string[]) {
  return request<{ ok: boolean }>(`/api/machines/${id}/routes`, {
    method: 'POST',
    body: JSON.stringify({ routes }),
  })
}

export function expireMachine(id: string) {
  return request<{ ok: boolean }>(`/api/machines/${id}/expire`, { method: 'POST' })
}

// setMachineExpiry disables a machine's key expiry, or re-enables it with
// expiry (an ISO timestamp) as the new date.
export function setMachineExpiry(
  id: string,
  change: { mode: 'disable' } | { mode: 'enable'; expiry: string },
) {
  return request<{ ok: boolean }>(`/api/machines/${id}/expire`, {
    method: 'POST',
    body: JSON.stringify(change),
  })
}

export function deleteMachine(id: string) {
  return request<{ ok: boolean }>(`/api/machines/${id}`, { method: 'DELETE' })
}

// SSHSession is everything the in-browser Tailscale client needs to join
// the tailnet and open a session to a machine (see handlers.CreateSSHSession).
export interface SSHSession {
  controlURL: string
  // Single use, short lived, and only ever held in memory.
  authKey: string
  // Lets the console delete the key once it's consumed, instead of
  // waiting out its short server-side TTL.
  authKeyId: string
  hostname: string
  target: string
  machineName: string
  loginName: string
}

export function createSSHSession(id: string) {
  return request<SSHSession>(`/api/machines/${id}/ssh-session`, { method: 'POST' })
}

// Roles mirror common tailnet-admin-tool conventions for UI parity; only
// owner/admin are actually enforced server-side (see handlers/roles.go).
export const ROLES = ['owner', 'admin', 'network_admin', 'it_admin', 'auditor', 'member'] as const
export type Role = (typeof ROLES)[number]

export interface Member {
  id: string
  name: string
  email: string
  role: Role
  pending: boolean
  suspended: boolean
  // Whether the company's directory suspended them, so only it can restore them.
  suspendedByDirectory: boolean
}

export interface MembersResponse {
  members: Member[]
  canManage: boolean
  callerId: string
  callerRole: Role
}

export function listMembers(signal?: AbortSignal) {
  return request<MembersResponse>('/api/members', { signal })
}

export function updateMemberRole(id: string, role: Role) {
  return request<{ ok: boolean }>(`/api/members/${id}/role`, {
    method: 'POST',
    body: JSON.stringify({ role }),
  })
}

// setMemberSuspended suspends or restores a member. It throws if the change
// was saved but hasn't reached their devices yet.
export async function setMemberSuspended(member: Member, suspended: boolean): Promise<void> {
  const res = await request<{ devicesUpdated: boolean }>(
    `/api/members/${member.id}/${suspended ? 'suspend' : 'restore'}`,
    { method: 'POST' },
  )
  if (!res.devicesUpdated) {
    throw new Error(
      `${member.name} is ${suspended ? 'suspended' : 'restored'}, but their devices couldn't be updated yet. Ownscale keeps trying.`,
    )
  }
}

export function approveMember(id: string) {
  return request<{ ok: boolean }>(`/api/members/${id}/approve`, { method: 'POST' })
}

export function removeMember(id: string) {
  return request<{ ok: boolean }>(`/api/members/${id}`, { method: 'DELETE' })
}

// deleteAccount deletes the caller's own account and ends their session.
export function deleteAccount() {
  return request<void>('/api/account', { method: 'DELETE' })
}

export function transferOwnership(memberId: string) {
  return request<{ ok: boolean }>('/api/members/transfer-ownership', {
    method: 'POST',
    body: JSON.stringify({ memberId }),
  })
}

export interface LoginServerInfo {
  loginServer: string
  subdomain: string
  baseDomain: string
  hasMachines: boolean
  // Whether the login server was ever changed.
  renamed: boolean
  // Why the login server can't change now; empty if it can.
  reason: string
  // Usable pre-auth keys, which keep working after a change.
  preAuthKeys: number
}

export function getLoginServer(signal?: AbortSignal) {
  return request<LoginServerInfo>('/api/login-server', { signal })
}

export function updateLoginServer(subdomain: string) {
  return request<{ loginServer: string }>('/api/login-server', {
    method: 'PUT',
    body: JSON.stringify({ subdomain }),
  })
}

export interface PendingSignUpOwner {
  name: string
  email: string
  // Whether the owner's login provider vouched for email.
  emailVerified: boolean
}

export interface PendingSignUpOrganization {
  id: string
  company: string
  domain: string
  owners: PendingSignUpOwner[]
  // Whether the company's directory vouches for the person, so nobody has to
  // approve them.
  approved: boolean
}

// PendingSignUp is a first login that matched join rules and has no account
// until the person makes a SignUpChoice.
export interface PendingSignUp {
  email: string
  organizations: PendingSignUpOrganization[]
}

export type SignUpChoice = 'join' | 'new-org'

export function getPendingSignUp(signal?: AbortSignal) {
  return request<PendingSignUp>('/api/pending-signup', { signal })
}

export function completePendingSignUp(choice: SignUpChoice, organizationId: string) {
  return request<{ ok: boolean }>('/api/pending-signup', {
    method: 'POST',
    body: JSON.stringify({ choice, organizationId }),
  })
}

// JoinRule lets anyone whose login through provider proves they belong to
// company sign up into the organization, pending approval.
export interface JoinRule {
  provider: string
  // Identifies the company to the provider, which may not be readable.
  key: string
  company: string
  role?: Role
  createdAt?: string
}

export interface JoinRulesResponse {
  rules: JoinRule[]
  // The rule the caller may add, if any: their own login's company, when it's
  // also the owner's.
  claimable: JoinRule | null
  // The company of the owner's login, or '' if it proves none.
  ownerCompany: string
  // Whether the organization can connect a GitHub organization.
  github: boolean
}

export function listJoinRules(signal?: AbortSignal) {
  return request<JoinRulesResponse>('/api/join-rules', { signal })
}

export function createJoinRule() {
  return request<{ rule: JoinRule }>('/api/join-rules', { method: 'POST' })
}

export function deleteJoinRule(rule: JoinRule) {
  return request<{ ok: boolean }>(
    `/api/join-rules/${encodeURIComponent(rule.provider)}/${encodeURIComponent(rule.key)}`,
    { method: 'DELETE' },
  )
}

// Directory is the company directory that suspends the organization's leavers.
export interface Directory {
  // Whether the organization can connect a SCIM directory.
  scim: boolean
  // The Google Workspace it can connect, or ''.
  googleDomain: string
  connected: boolean
  // The login provider the connected directory belongs to.
  provider: string
  url: string
  // The Google admin who gave access, or the GitHub organization's name.
  connectedAs: string
  // Empty until the directory's first request or listing.
  lastSyncAt: string
  // Why the last sync failed, or ''.
  lastError: string
  users: number
  // Whether the directory says the owner left; owners are never suspended.
  ownerLeft: boolean
  // Members the directory doesn't list, so it can't suspend them.
  unmatched: { id: string; name: string; email: string }[]
}

export function getDirectory(signal?: AbortSignal) {
  return request<Directory>('/api/directory', { signal })
}

// createDirectoryToken connects the directory, or replaces its token. The
// token can't be read again.
export function createDirectoryToken() {
  return request<{ token: string; url: string }>('/api/directory/token', { method: 'POST' })
}

// syncDirectory reads the connected Google Workspace or GitHub organization now.
export function syncDirectory() {
  return request<Directory>('/api/directory/sync', { method: 'POST' })
}

// githubConnectURL starts connecting the GitHub organization with name.
export function githubConnectURL(name: string) {
  return `/api/directory/github/connect?org=${encodeURIComponent(name)}`
}

export function disconnectDirectory() {
  return request<{ ok: boolean }>('/api/directory', { method: 'DELETE' })
}

export interface Invite {
  id: string
  name: string | null
  role: Role
  token: string
  createdAt: string
  expiresAt: string
}

export function listInvites(signal?: AbortSignal) {
  return request<{ invites: Invite[] }>('/api/invites', { signal })
}

export function createInvite(name: string, role: Role) {
  return request<{ invite: Invite }>('/api/invites', {
    method: 'POST',
    body: JSON.stringify({ name, role }),
  })
}

export function deleteInvite(id: string) {
  return request<{ ok: boolean }>(`/api/invites/${id}`, { method: 'DELETE' })
}

export interface InvitePreview {
  valid: boolean
  organizationName: string
  organizationDomain: string
  invitedBy: string
  role: Role
}

export function getInvitePreview(token: string, signal?: AbortSignal) {
  return request<InvitePreview>(`/api/invites/${token}`, { signal })
}

export interface AccessControlResponse {
  content: string
  canManage: boolean
}

export function getAccessControlPolicy(signal?: AbortSignal) {
  return request<AccessControlResponse>('/api/access-control', { signal })
}

// checkAccessControlPolicy validates content and runs its tests without
// saving; it rejects with the failing tests' details.
export function checkAccessControlPolicy(content: string) {
  return request<{ ok: boolean }>('/api/access-control/check', {
    method: 'POST',
    body: JSON.stringify({ content }),
  })
}

export function updateAccessControlPolicy(content: string) {
  return request<{ ok: boolean }>('/api/access-control', {
    method: 'PUT',
    body: JSON.stringify({ content }),
  })
}

export function formatHuJSON(content: string) {
  return request<{ content: string }>('/api/hujson/format', {
    method: 'POST',
    body: JSON.stringify({ content }),
  })
}

export interface AuthRestrictionsResponse {
  domains: string[]
  groups: string[]
  users: string[]
  notes: string
  canManage: boolean
}

export type AuthRestrictionsUpdate = Pick<
  AuthRestrictionsResponse,
  'domains' | 'groups' | 'users' | 'notes'
>

export function getAuthRestrictions(signal?: AbortSignal) {
  return request<AuthRestrictionsResponse>('/api/auth-restrictions', { signal })
}

export function updateAuthRestrictions(update: AuthRestrictionsUpdate) {
  return request<{ ok: boolean }>('/api/auth-restrictions', {
    method: 'PUT',
    body: JSON.stringify(update),
  })
}

export interface DNSRecord {
  name: string
  type: string
  value: string
}

export interface Nameservers {
  global: string[]
  // Maps a domain to the nameservers used for it and its subdomains.
  split: Record<string, string[]>
}

export interface DNSConfig {
  baseDomain: string
  magicDns: boolean
  nameservers: Nameservers
  searchDomains: string[]
  extraRecords: DNSRecord[]
}

export interface DERPServer {
  hostName: string
  // Optional; devices resolve hostName when empty.
  ipv4: string
  ipv6: string
}

export interface DERPSettings {
  // Tailscale's public relays.
  tailscale: boolean
  // The relays run by ownscale.net.
  ownscale: boolean
  servers: DERPServer[]
}

export interface DNSSettingsResponse {
  dns: DNSConfig
  derp: DERPSettings
  canManage: boolean
  // Whether the server can issue node certificates; also needs Magic DNS.
  httpsCertificates: boolean
  certsThisWeek: number
  certsPerWeek: number
}

export function getDNSSettings(signal?: AbortSignal) {
  return request<DNSSettingsResponse>('/api/dns', { signal })
}

export function updateDNSSettings(dns: DNSConfig) {
  return request<{ ok: boolean }>('/api/dns', {
    method: 'PUT',
    body: JSON.stringify(dns),
  })
}

export function updateDERPSettings(derp: DERPSettings) {
  return request<{ ok: boolean }>('/api/dns/derp', {
    method: 'PUT',
    body: JSON.stringify(derp),
  })
}

export interface PreAuthKey {
  id: string
  key: string
  user: HeadscaleUser | null
  reusable: boolean
  ephemeral: boolean
  used: boolean
  aclTags: string[] | null
  createdAt: string
  expiration: string
  // expired is whether expiration has passed by the server's clock.
  expired: boolean
  // revoked keys stop working; headscale lists them for a while after.
  revoked: boolean
}

export interface AuthKeysResponse {
  // Members only get their own keys.
  authKeys: PreAuthKey[]
  users: HeadscaleUser[]
  // The members the caller may create keys for.
  assignableUsers: AssignableUser[]
  canManage: boolean
}

export function listAuthKeys(signal?: AbortSignal) {
  return request<AuthKeysResponse>('/api/auth-keys', { signal })
}

export interface CreateAuthKeyParams {
  memberId?: string
  aclTags?: string[]
  expiryDays: number
  reusable: boolean
  ephemeral: boolean
}

export function createAuthKey(params: CreateAuthKeyParams) {
  return request<{ authKey: PreAuthKey }>('/api/auth-keys', {
    method: 'POST',
    body: JSON.stringify(params),
  })
}

export function revokeAuthKey(id: string) {
  return request<{ ok: boolean }>(`/api/auth-keys/${id}`, { method: 'DELETE' })
}

export interface FunnelRoute {
  id: string
  label: string
  hostname: string
  targetNodeId: string
  targetNodeName: string
  targetNodeMissing: boolean
  targetPort: number
  createdAt: string
  createdBy?: string
}

export interface FunnelRoutesResponse {
  funnelRoutes: FunnelRoute[]
  hostnameSuffix: string
  canManage: boolean
}

export function listFunnelRoutes(signal?: AbortSignal) {
  return request<FunnelRoutesResponse>('/api/funnel', { signal })
}

export interface CreateFunnelRouteParams {
  label: string
  targetNodeId: string
  targetPort: number
}

export function createFunnelRoute(params: CreateFunnelRouteParams) {
  return request<{ funnelRoute: FunnelRoute }>('/api/funnel', {
    method: 'POST',
    body: JSON.stringify(params),
  })
}

export function deleteFunnelRoute(id: string) {
  return request<{ ok: boolean }>(`/api/funnel/${id}`, { method: 'DELETE' })
}

export interface Passkey {
  id: string
  name: string
  createdAt: string
  lastUsedAt: string | null
  synced: boolean
}

export function listPasskeys(signal?: AbortSignal) {
  return request<{ passkeys: Passkey[] }>('/api/passkeys', { signal })
}

export function deletePasskey(id: string) {
  return request<{ ok: boolean }>(`/api/passkeys/${id}`, { method: 'DELETE' })
}

// The passkey begin/finish endpoints use go-webauthn's JSON shapes (options
// wrapped in "publicKey"), which lib/webauthn.ts adapts for the browser.

export function passkeyRegisterBegin(username: string, next?: string) {
  return request<{ publicKey: PublicKeyCredentialCreationOptionsJSON }>(
    '/api/passkey/register/begin',
    { method: 'POST', body: JSON.stringify({ username, next }) },
  )
}

export function passkeyRegisterFinish(response: RegistrationResponseJSON) {
  return request<void>('/api/passkey/register/finish', {
    method: 'POST',
    body: JSON.stringify(response),
  })
}

export function passkeyLoginBegin(next?: string) {
  return request<{ publicKey: PublicKeyCredentialRequestOptionsJSON }>('/api/passkey/login/begin', {
    method: 'POST',
    body: JSON.stringify({ next }),
  })
}

export function passkeyLoginFinish(response: AuthenticationResponseJSON) {
  return request<void>('/api/passkey/login/finish', {
    method: 'POST',
    body: JSON.stringify(response),
  })
}

export function passkeyAddBegin(name: string) {
  return request<{ publicKey: PublicKeyCredentialCreationOptionsJSON }>(
    '/api/passkeys/register/begin',
    { method: 'POST', body: JSON.stringify({ name }) },
  )
}

export function passkeyAddFinish(response: RegistrationResponseJSON) {
  return request<{ passkey: Passkey }>('/api/passkeys/register/finish', {
    method: 'POST',
    body: JSON.stringify(response),
  })
}
