const storageKey = 'rename-org-dismissed'

// renameDismissed reports whether userID dismissed the rename dialog in this
// browser since logging in.
export function renameDismissed(userID: string): boolean {
  return localStorage.getItem(storageKey) === userID
}

export function dismissRename(userID: string) {
  localStorage.setItem(storageKey, userID)
}

export function clearRenameDismissal() {
  localStorage.removeItem(storageKey)
}
