package auth

import (
	"net/http"
	"time"
)

// SessionCookieName is the cookie the dashboard uses to hold the access token.
const SessionCookieName = "ledger_session"

// SetSessionCookie stores token in the session cookie until expires.
//
// The dashboard is served from a different site than the API, so the cookie has
// to be SameSite=None; writes are protected by the X-Requested-With check in
// Authenticate and by the CORS allow-list.
func SetSessionCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expires,
		MaxAge:   int(time.Until(expires).Seconds()),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteNoneMode,
	})
}

// ClearSessionCookie removes the session cookie.
func ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteNoneMode,
	})
}
