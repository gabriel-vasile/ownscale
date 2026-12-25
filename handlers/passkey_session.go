package handlers

import (
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

const passkeyCeremonyTTL = 5 * time.Minute
const passkeyCeremonyCookie = "__Host-ownscale_webauthn_session"

// maxPasskeyCeremonies bounds the store's memory, as anyone can begin a
// ceremony.
const maxPasskeyCeremonies = 10_000

// maxCeremonyFieldLen bounds the caller-chosen strings a ceremony stores.
const maxCeremonyFieldLen = 2048

// passkeyCeremony holds everything a register/login "begin" step needs to
// pass along to its matching "finish" step. Email is set only for
// self-registration (anonymous, no user yet); UserID is set only when an
// already-authenticated caller is adding an extra passkey via Settings;
// Next preserves the post-login redirect target (e.g. an invite accept
// path) across the ceremony, the same way nextCookieName does for OAuth.
type passkeyCeremony struct {
	Session       *webauthn.SessionData
	Username      string
	Email         string
	PendingUserID string
	UserID        string
	Name          string
	Next          string
}
