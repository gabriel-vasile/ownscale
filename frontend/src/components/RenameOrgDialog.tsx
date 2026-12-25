import { useState, type FormEvent } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { errorMessage, getLoginServer, updateLoginServer } from '../api'
import { useAuth } from '../authContext'
import { useConfirm } from '../lib/confirm'
import { docPageURL } from '../lib/faq'
import { rawTextProps } from '../lib/inputProps'
import { dismissRename } from '../lib/renameDismissal'
import Modal from './Modal'
import { ErrorAlert } from './ui'

// RenameOrgDialog offers managers a friendlier organization name until the
// first device joins. Devices keep the URL they joined with, so the name is
// fixed after. It stays closed while blocked, e.g. by another dialog.
export default function RenameOrgDialog({ userID, blocked }: { userID: string; blocked: boolean }) {
  const { refresh } = useAuth()
  const confirm = useConfirm()
  const [subdomain, setSubdomain] = useState('')
  const [dismissal, setDismissal] = useState<'none' | 'confirming' | 'done'>('none')
  const query = useQuery({
    queryKey: ['loginServer'],
    queryFn: ({ signal }) => getLoginServer(signal),
    // A cached answer could open the dialog after a rename or a first device.
    gcTime: 0,
  })
  const rename = useMutation({ mutationFn: updateLoginServer, onSuccess: refresh })
  const info = query.data
  if (!info || info.reason || info.renamed || rename.isSuccess) return null

  const dismiss = async () => {
    if (rename.isPending) return
    setDismissal('confirming')
    const ok = await confirm({
      title: 'Rename later?',
      message:
        'To see this again, log out and log back in. You can rename your organization until its first device joins.',
      confirmLabel: 'Dismiss',
    })
    if (ok) dismissRename(userID)
    setDismissal(ok ? 'done' : 'none')
  }
  const submit = (e: FormEvent) => {
    e.preventDefault()
    rename.mutate(subdomain)
  }

  return (
    <Modal
      open={!blocked && dismissal === 'none'}
      onClose={() => void dismiss()}
      title="Rename your organization"
    >
      <p className="text-sm">
        Your organization is called{' '}
        <span className="inline-block max-w-full break-words font-bold">
          <code className="font-mono">{info.subdomain}</code>.
        </span>{' '}
        While there are no machines registered you can change to a friendlier name.
      </p>
      <form className="mt-4" onSubmit={submit}>
        <ErrorAlert error={rename.error ? errorMessage(rename.error) : null} />
        <label className="input input-bordered w-full">
          <span className="opacity-60">https://</span>
          <input
            {...rawTextProps}
            type="text"
            aria-label="New organization name"
            placeholder={info.subdomain}
            pattern="[a-z0-9]{4,20}"
            title="4 to 20 lowercase letters and digits"
            required
            autoFocus
            disabled={rename.isPending}
            value={subdomain}
            onChange={(e) => setSubdomain(e.target.value.toLowerCase())}
          />
          <span className="opacity-60">.{info.baseDomain}</span>
        </label>
        <p className="mt-1 text-xs opacity-60">
          4 to 20 lowercase letters and digits.{' '}
          <a
            className="link"
            href={docPageURL('use-cases/organizations', 'login-server')}
            target="_blank"
            rel="noreferrer"
          >
            Naming rules
          </a>
        </p>
        <div className="modal-action">
          <button
            type="submit"
            className="btn btn-primary"
            disabled={rename.isPending || subdomain === '' || subdomain === info.subdomain}
          >
            Rename
          </button>
          {/* Kept narrow because the modal clips what overflows it. */}
          <span
            className="tooltip tooltip-top before:max-w-32"
            data-tip="Log out and log back in to get this chance again"
          >
            <button
              type="button"
              className="btn btn-ghost"
              disabled={rename.isPending}
              onClick={() => void dismiss()}
            >
              Dismiss
            </button>
          </span>
        </div>
      </form>
    </Modal>
  )
}
