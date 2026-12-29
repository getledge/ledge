package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"html/template"
	"net/http"

	"github.com/scott/ledge/internal/storage/sqlite"
)

var loginTmpl = template.Must(template.New("login").Parse(`<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="strict-origin">
<title>Sign in — Ledge</title>
<link rel="stylesheet" href="/assets/style.css">
</head>
<body class="login-body">
<main class="login-card">
<div class="login-brand">
<span class="brand-mark" aria-hidden="true"><svg width="14" height="14" viewBox="0 0 16 16" fill="none"><path d="M3 2.5H6V10.5H13.5V13.5H3V2.5Z" fill="#fff"/><rect x="8" y="6" width="5.5" height="2.4" rx="1" fill="#b7dcff"/></svg></span>
<h1>Ledge</h1>
</div>
<p class="login-sub">Single-node structured logs &amp; error tracking</p>
{{if .Local}}
<form class="login-form" method="POST" action="/login">
<label for="login-token">Access Token</label>
<input id="login-token" type="password" name="token" required autocomplete="off" placeholder="64-hex read token">
<button type="submit" class="btn-primary">Sign in</button>
</form>
{{end}}
{{if .OIDC}}
<p class="login-oidc"><a class="btn-link-primary" href="/auth/login">Sign in with OIDC</a></p>
{{end}}
</main>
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
