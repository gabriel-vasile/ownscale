import { Plus } from 'lucide-react'
import { useState } from 'react'
import { rawTextProps } from '../lib/inputProps'

// ListEditor renders a simple list of chips with per-item remove buttons
// plus an inline add form, for editing plain string lists (e.g.
// nameservers, search domains).
export default function ListEditor({
  items,
  placeholder,
  disabled,
  onChange,
}: {
  items: string[]
  placeholder: string
  disabled: boolean
  onChange: (items: string[]) => void
}) {
  const [value, setValue] = useState('')
  const [duplicate, setDuplicate] = useState(false)

  const add = () => {
    const v = value.trim()
    if (!v) return
    if (items.includes(v)) {
      setDuplicate(true)
      return
    }
    onChange([...items, v])
    setValue('')
  }

  return (
    <div>
      <div className="flex flex-wrap gap-2 mb-3">
        {items.length === 0 && (
          <span className="text-sm text-base-content/60">None configured</span>
        )}
        {items.map((item) => (
          <span
            key={item}
            className="badge badge-lg h-auto min-h-7 max-w-full gap-2 py-px whitespace-normal wrap-anywhere"
          >
            {item}
            {!disabled && (
              <button
                type="button"
                className="cursor-pointer"
                aria-label={`Remove ${item}`}
                onClick={() => onChange(items.filter((i) => i !== item))}
              >
                ✕
              </button>
            )}
          </span>
        ))}
      </div>
      {!disabled && (
        <div className="flex gap-2">
          <input
            {...rawTextProps}
            type="text"
            className="input input-bordered input-sm flex-1 min-w-0"
            placeholder={placeholder}
            value={value}
            onChange={(e) => {
              setValue(e.target.value)
              setDuplicate(false)
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault()
                add()
              }
            }}
          />
          <button type="button" className="btn btn-sm" onClick={add}>
            <Plus className="size-3.5" aria-hidden="true" />
            Add
          </button>
        </div>
      )}
      {duplicate && (
        <p className="text-sm text-error mt-1" role="alert">
          {value.trim()} is already in the list.
        </p>
      )}
    </div>
  )
}
