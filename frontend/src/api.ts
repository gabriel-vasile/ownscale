// api client: thin wrapper around fetch() for the Ownscale console's JSON API.
// All calls are same-origin and rely on the session cookie set by the
// server-driven OAuth flow (see /auth/{provider}).

import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
  AuthenticationResponseJSON,
} from '@simplewebauthn/browser'
import createClient from 'openapi-fetch'
import type { components, paths } from './api.gen'

type Schemas = components['schemas']
export type User = Schemas['SessionUser']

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

export type Organization = Schemas['OrganizationResponse']

export type AssignableUser = Schemas['AssignableUser']

export type HeadscaleUser = Schemas['User']

export type Machine = Schemas['MachineResponse']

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

// client calls the console API with paths, parameters and bodies typed by
// api/openapi.yaml.
const client = createClient<paths>({ credentials: 'same-origin' })

// failure returns the error for res, a failed answer with body, and tells
// AuthProvider when the session is gone.
function failure(res: Response, body: unknown): ApiError {
  if (res.status === 401 && new URL(res.url, window.location.href).pathname !== '/api/session') {
    window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT))
  }
  const msg = (body as { error?: string } | undefined)?.error
  return new ApiError(res.status, msg ?? res.statusText)
}

// call returns the data of a client call, or throws its ApiError.
async function call<T>(p: Promise<{ data?: T; error?: unknown; response: Response }>): Promise<T> {
  const { data, error, response } = await p
  if (!response.ok) throw failure(response, error)
  return data as T
}

// request calls an endpoint the API document doesn't describe: the passkey
// ceremonies.
async function request<T>(path: string, init: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
  })
  if (res.status === 204) {
    return undefined as T
  }
  const body = await res.json().catch(() => ({}))
  if (!res.ok) throw failure(res, body)
  return body as T
}

export function getSession() {
  return call(client.GET('/api/session'))
}

export type AuthProviders = Schemas['AuthProvidersStatus']

// getAuthProviders reports which upstream login providers are configured,
// so the login page can grey out buttons for ones that aren't (see
// handlers.AuthProviders). Public: called before the user is signed in.
export function getAuthProviders() {
  return call(client.GET('/api/auth/providers'))
}

export function logout() {
  return call(client.POST('/api/logout'))
}

export type MachinesResponse = Schemas['Machines']

type MachineStatus = NonNullable<
  NonNullable<paths['/api/machines']['get']['parameters']['query']>['status']
>

const machineStatuses: readonly string[] = [
  'online',
  'offline',
  'expired',
] satisfies MachineStatus[]

// isMachineStatus reports whether s, e.g. from the page's URL, is a status
// the server filters on.
function isMachineStatus(s: string | undefined): s is MachineStatus {
  return s !== undefined && machineStatuses.includes(s)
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
  // Empty filters are left out, and so is a status the server would reject.
  const query = {
    q: params.q || undefined,
    user: params.user || undefined,
    status: isMachineStatus(params.status) ? params.status : undefined,
  }
  return call(client.GET('/api/machines', { params: { query }, signal }))
}

export type DeviceInfo = Schemas['DeviceInfo']

export type MachineDetailResponse = Schemas['MachineDetail']

export function getMachineByIP(ip: string, signal?: AbortSignal) {
  return call(client.GET('/api/machines/by-ip/{ip}', { params: { path: { ip } }, signal }))
}

export function registerMachine(memberId: string, key: string) {
  return call(client.POST('/api/machines/register', { body: { memberId, key } }))
}

export function renameMachine(id: string, name: string) {
  return call(
    client.POST('/api/machines/{id}/rename', { params: { path: { id } }, body: { name } }),
  )
}

export function setMachineTags(id: string, tags: string[]) {
  return call(client.POST('/api/machines/{id}/tags', { params: { path: { id } }, body: { tags } }))
}

// isExitRoute reports whether route is one of the two default routes a
// machine advertises to act as an exit node.
export function isExitRoute(route: string): boolean {
  return route === '0.0.0.0/0' || route === '::/0'
}

export type ExitNodeStatus = 'none' | 'awaiting' | 'approved'

// exitNodeStatus reports whether m advertises itself as an exit node and,
// if so, whether that has been approved.
export function exitNodeStatus(m: Machine): ExitNodeStatus {
  if (!(m.availableRoutes ?? []).some(isExitRoute)) return 'none'
  return (m.approvedRoutes ?? []).some(isExitRoute) ? 'approved' : 'awaiting'
}

export function setMachineRoutes(id: string, routes: string[]) {
  return call(
    client.POST('/api/machines/{id}/routes', { params: { path: { id } }, body: { routes } }),
  )
}

export function expireMachine(id: string) {
  return call(client.POST('/api/machines/{id}/expire', { params: { path: { id } } }))
}

// setMachineExpiry disables a machine's key expiry, or re-enables it with
// expiry (an ISO timestamp) as the new date.
export function setMachineExpiry(
  id: string,
  change: { mode: 'disable' } | { mode: 'enable'; expiry: string },
) {
  return call(client.POST('/api/machines/{id}/expire', { params: { path: { id } }, body: change }))
}

export function deleteMachine(id: string) {
  return call(client.DELETE('/api/machines/{id}', { params: { path: { id } } }))
}

export type SSHSession = Schemas['SshSessionResponse']

export function createSSHSession(id: string) {
  return call(client.POST('/api/machines/{id}/ssh-session', { params: { path: { id } } }))
}

// Roles mirror common tailnet-admin-tool conventions for UI parity; only
// owner/admin are actually enforced server-side (see handlers/roles.go).
export const ROLES = ['owner', 'admin', 'network_admin', 'it_admin', 'auditor', 'member'] as const
export type Role = (typeof ROLES)[number]

export type Member = Schemas['Member']

export type MembersResponse = Schemas['Members']

export function listMembers(signal?: AbortSignal) {
  return call(client.GET('/api/members', { signal }))
}

export function updateMemberRole(id: string, role: Role) {
  return call(client.POST('/api/members/{id}/role', { params: { path: { id } }, body: { role } }))
}

export function removeMember(id: string) {
  return call(client.DELETE('/api/members/{id}', { params: { path: { id } } }))
}

// deleteAccount deletes the caller's own account and ends their session.
export function deleteAccount() {
  return call(client.DELETE('/api/account'))
}

export function transferOwnership(memberId: string) {
  return call(client.POST('/api/members/transfer-ownership', { body: { memberId } }))
}

export type Invite = Schemas['Invite']

export function listInvites(signal?: AbortSignal) {
  return call(client.GET('/api/invites', { signal }))
}

export function createInvite(name: string, role: Role) {
  return call(client.POST('/api/invites', { body: { name, role } }))
}

export function deleteInvite(id: string) {
  return call(client.DELETE('/api/invites/{id}', { params: { path: { id } } }))
}

export type InvitePreview = Schemas['InvitePreview']

export function getInvitePreview(token: string, signal?: AbortSignal) {
  return call(client.GET('/api/invites/{token}', { params: { path: { token } }, signal }))
}

export type AccessControlResponse = Schemas['HujsonDocument']

export function getAccessControlPolicy(signal?: AbortSignal) {
  return call(client.GET('/api/access-control', { signal }))
}

// checkAccessControlPolicy validates content and runs its tests without
// saving; it rejects with the failing tests' details.
export function checkAccessControlPolicy(content: string) {
  return call(client.POST('/api/access-control/check', { body: { content } }))
}

export function updateAccessControlPolicy(content: string) {
  return call(client.PUT('/api/access-control', { body: { content } }))
}

export function formatHuJSON(content: string) {
  return call(client.POST('/api/hujson/format', { body: { content } }))
}

export type AuthRestrictionsResponse = Schemas['HujsonDocument']

export function getAuthRestrictions(signal?: AbortSignal) {
  return call(client.GET('/api/auth-restrictions', { signal }))
}

export function updateAuthRestrictions(content: string) {
  return call(client.PUT('/api/auth-restrictions', { body: { content } }))
}

export type DNSRecord = Schemas['DNSRecord']
export type Nameservers = Schemas['Nameservers']
export type DNSConfig = Schemas['DNSConfig']
export type DERPServer = Schemas['DERPServer']
export type DERPSettings = Schemas['DERPSettings']
export type DNSSettingsResponse = Schemas['DnsSettings']
export function getDNSSettings(signal?: AbortSignal) {
  return call(client.GET('/api/dns', { signal }))
}

export function updateDNSSettings(dns: DNSConfig) {
  return call(client.PUT('/api/dns', { body: dns }))
}

export function updateDERPSettings(derp: DERPSettings) {
  return call(client.PUT('/api/dns/derp', { body: derp }))
}

export type PreAuthKey = Schemas['PreAuthKey']

export type AuthKeysResponse = Schemas['AuthKeys']

export function listAuthKeys(signal?: AbortSignal) {
  return call(client.GET('/api/auth-keys', { signal }))
}

export type CreateAuthKeyParams = Schemas['CreateAuthKeyInputBody']

export function createAuthKey(params: CreateAuthKeyParams) {
  return call(client.POST('/api/auth-keys', { body: params }))
}

export function revokeAuthKey(id: string) {
  return call(client.DELETE('/api/auth-keys/{id}', { params: { path: { id } } }))
}

export type FunnelRoute = Schemas['FunnelRouteResponse']

export type FunnelRoutesResponse = Schemas['FunnelRoutes']

export function listFunnelRoutes(signal?: AbortSignal) {
  return call(client.GET('/api/funnel', { signal }))
}

export type CreateFunnelRouteParams = Schemas['CreateFunnelRouteInputBody']

export function createFunnelRoute(params: CreateFunnelRouteParams) {
  return call(client.POST('/api/funnel', { body: params }))
}

export function deleteFunnelRoute(id: string) {
  return call(client.DELETE('/api/funnel/{id}', { params: { path: { id } } }))
}

export type Passkey = Schemas['PasskeyCredentialSummary']

export function listPasskeys(signal?: AbortSignal) {
  return call(client.GET('/api/passkeys', { signal }))
}

export function deletePasskey(id: string) {
  return call(client.DELETE('/api/passkeys/{id}', { params: { path: { id } } }))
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
