import { useState, type ReactNode } from 'react'
import { BookOpen } from 'lucide-react'
import type { RouteStatus } from '../api'
import { docPageURL } from '../lib/faq'

// PageHeader is a page's title, with an optional subtitle and the page's
// main actions next to it.
export function PageHeader({
  title,
  subtitle,
  children,
}: {
  title: string
  subtitle?: ReactNode
  children?: ReactNode
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 mb-5">
      <div className="min-w-0">
        <h1 className="text-[22px] font-semibold tracking-tight wrap-anywhere">{title}</h1>
        {subtitle && <p className="text-sm text-base-content/60 mt-0.5">{subtitle}</p>}
      </div>
      {children}
    </div>
  )
}

const statusStyles = {
  online: {
    label: 'Connected',
    badge: 'badge-success badge-soft',
    marker: 'size-1.5 rounded-full bg-current',
  },
  offline: {
    label: 'Offline',
    badge: 'badge-outline text-base-content/60',
    marker: 'size-1.5 rounded-full border border-current',
  },
  expired: {
    label: 'Expired',
    badge: 'badge-warning badge-soft',
    marker: 'size-1.5 rotate-45 bg-current',
  },
}

// StatusBadge shows a machine status by marker shape and label, not color alone.
export function StatusBadge({ status }: { status: keyof typeof statusStyles }) {
  const st = statusStyles[status]
  return (
    <span className={`badge badge-sm gap-1.5 ${st.badge}`}>
      <span className={st.marker} aria-hidden="true" />
      {st.label}
    </span>
  )
}

// TagBadge shows an ACL tag. Tags can be longer than the space they get, so the
// badge grows when its text wraps.
export function TagBadge({ tag }: { tag: string }) {
  return (
    <span className="badge badge-outline badge-sm font-mono h-auto min-h-5 [white-space:inherit] @max-4xl:shrink @max-4xl:whitespace-normal @max-4xl:wrap-anywhere">
      {tag}
    </span>
  )
}

// RouteBadge marks a machine that advertises routes of one kind, warning
// while they await approval, and is nothing when it advertises none.
function RouteBadge({
  status,
  label,
  anchor,
}: {
  status: RouteStatus
  label: string
  anchor: string
}) {
  if (status === 'none') return null
  const approved = status === 'approved'
  return (
    <a
      href={docPageURL('reference/node-types', anchor)}
      target="_blank"
      rel="noreferrer"
      className={`badge badge-sm ${approved ? 'badge-primary' : 'badge-warning badge-soft'}`}
      title={approved ? undefined : 'Approve it from Edit route settings'}
    >
      {approved ? label : `${label} · awaiting approval`}
    </a>
  )
}

// ExitNodeBadge marks a machine that advertises itself as an exit node.
export function ExitNodeBadge({ status }: { status: RouteStatus }) {
  return <RouteBadge status={status} label="Exit node" anchor="exit-node" />
}

// SubnetRouterBadge marks a machine that advertises subnet routes.
export function SubnetRouterBadge({ status }: { status: RouteStatus }) {
  return <RouteBadge status={status} label="Subnet router" anchor="subnet-router" />
}

// DocBadge is a badge that links to the docs explaining what it marks.
function DocBadge({
  anchor,
  className,
  title,
  children,
}: {
  anchor: string
  className: string
  title: string
  children: ReactNode
}) {
  return (
    <a
      href={docPageURL('reference/node-types', anchor)}
      target="_blank"
      rel="noreferrer"
      className={`badge badge-sm gap-1 ${className}`}
      title={title}
    >
      <BookOpen className="size-3.5" aria-hidden="true" />
      {children}
    </a>
  )
}

// SSHNodeBadge marks the node a browser SSH session registers.
export function SSHNodeBadge() {
  return (
    <DocBadge
      anchor="ssh-node"
      className="badge-accent"
      title="Created for a browser SSH session; removed when the session ends"
    >
      SSH node
    </DocBadge>
  )
}

// AgentBadge marks the device Ownscale runs for funnels.
export function AgentBadge() {
  return (
    <DocBadge
      anchor="agent"
      className="badge-info"
      title="Automatically created for the funnel feature"
    >
      Agent
    </DocBadge>
  )
}

// EphemeralBadge marks a node that headscale removes soon after it
// disconnects.
export function EphemeralBadge() {
  return (
    <DocBadge
      anchor="ephemeral-device"
      className="badge-ghost"
      title="Removed automatically once it logs out or stays offline"
    >
      Ephemeral
    </DocBadge>
  )
}

// ErrorAlert shows error, and nothing when there is none. It is a fixed
// toast so it stays visible however far the page is scrolled; inline keeps it
// in the page flow, for when the error is the page's content.
export function ErrorAlert({ error, inline = false }: { error: string | null; inline?: boolean }) {
  const [dismissed, setDismissed] = useState<string | null>(null)
  // Forget the dismissal once the error is gone, so the same error shows again.
  if (!error && dismissed !== null) setDismissed(null)

  if (!error) return null
  const message = (
    <span
      className={`min-w-0 whitespace-pre-wrap wrap-anywhere ${error.includes('\n') ? 'font-mono text-sm' : ''}`}
    >
      {error}
    </span>
  )
  if (inline) {
    return (
      <div role="alert" className="alert alert-error mb-4">
        {message}
      </div>
    )
  }
  if (dismissed === error) return null
  return (
    // Above modals, so errors raised inside a dialog are not hidden.
    <div className="toast toast-top toast-end z-[1000]">
      <div role="alert" className="alert alert-error max-w-md">
        {message}
        <button
          type="button"
          className="btn btn-ghost btn-xs"
          aria-label="Dismiss error"
          onClick={() => setDismissed(error)}
        >
          ✕
        </button>
      </div>
    </div>
  )
}

// PageSpinner stands in for a page's content while it loads; fullScreen
// fills the window for pages shown outside the console layout.
export function PageSpinner({ fullScreen = false }: { fullScreen?: boolean }) {
  return (
    <div className={`flex items-center justify-center ${fullScreen ? 'min-h-screen' : 'h-64'}`}>
      <span className="loading loading-spinner loading-lg"></span>
    </div>
  )
}

// EmptyRow is a table's only row when there's nothing to list.
export function EmptyRow({ colSpan, children }: { colSpan: number; children: ReactNode }) {
  return (
    <tr>
      <td colSpan={colSpan} className="text-sm text-base-content/60">
        {children}
      </td>
    </tr>
  )
}
