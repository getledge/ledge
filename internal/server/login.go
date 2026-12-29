package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"html/template"
	"net/http"

	"example.invalid/hearthlog/internal/storage/sqlite"
)

var loginTmpl = template.Must(template.New("login").Parse(`<!DOCTYPE html>
<html><head><title>Sign in</title></head>
<body>
{{if .Local}}
<form method="POST" action="/login">
<label>Token <input type="password" name="token" required></label>
<button type="submit">Sign in</button>
</form>
{{end}}
{{if .OIDC}}
<p><a href="/auth/login">Sign in with OIDC</a></p>
{{end}}
</body></html>`))

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = loginTmpl.Execute(w, struct {
			Local bool
			OIDC  bool
		}{Local: s.hasLocal, OIDC: s.oidc != nil})
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !s.hasLocal {
		s.diag.authDenied.Add(1)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	if r.Header.Get("Origin") != s.origin {
		s.diag.authDenied.Add(1)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	if ct := r.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	token := r.PostFormValue("token")
	if len(token) != 64 {
		s.diag.authDenied.Add(1)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if _, err := hex.DecodeString(token); err != nil {
		s.diag.authDenied.Add(1)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	tokenHash := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(tokenHash[:], s.readHash[:]) != 1 {
		s.diag.authDenied.Add(1)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	session, err := s.createSession(r.Context(), demoWorkspace, sqlite.RoleOperator, "local", "local_demo", true)
	if err != nil {
		if errors.Is(err, sqlite.ErrBusy) {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "service busy", http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	s.setSessionCookie(w, session)
	http.Redirect(w, r, "/investigate", http.StatusSeeOther)
}
