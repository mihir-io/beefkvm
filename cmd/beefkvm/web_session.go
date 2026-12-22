package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/zheng1/beefkvm/internal/apcp"
)

const sessionCookie = "ikvm-token"

var loginPage = template.Must(template.ParseFS(webFS, "web/login.html"))

type consoleServer struct {
	config       bridgeConfig
	lifetime     time.Duration
	secureCookie bool
	legacy       bool

	loginMu   sync.Mutex // serializes BMC login attempts
	nextLogin time.Time
	mu        sync.Mutex
	current   *consoleSession
}

type consoleSession struct {
	token    string
	expires  time.Time
	ctx      context.Context
	cancel   context.CancelFunc
	handler  http.Handler
	requests sync.RWMutex
}

func (s *consoleServer) openSession(user, pass string) (*consoleSession, error) {
	b, err := s.config.open(user, pass, !s.legacy)
	if err != nil {
		return nil, err
	}

	var token [32]byte
	rand.Read(token[:])
	session := &consoleSession{token: hex.EncodeToString(token[:]), handler: b.handler()}
	if s.legacy {
		session.ctx, session.cancel = context.WithCancel(context.Background())
	} else {
		session.expires = time.Now().Add(s.lifetime)
		session.ctx, session.cancel = context.WithDeadline(context.Background(), session.expires)
	}

	s.mu.Lock()
	s.current = session
	s.mu.Unlock()
	go func() {
		b.run(session.ctx)
		// Cancellation stops streams and prevents new requests. Wait for
		// existing handlers before closing media and IPMI resources.
		session.requests.Lock()
		b.close()
		session.requests.Unlock()
		s.mu.Lock()
		s.current = nil
		s.mu.Unlock()
	}()
	return session, nil
}

func (b *bridge) handler() http.Handler {
	sub, _ := fs.Sub(webFS, "web")
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(http.FS(sub)))
	mux.HandleFunc("/ws", b.serveWS)
	mux.HandleFunc("/ws/sol", b.serveSOL)
	mux.HandleFunc("GET /api/session", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/api/screen.png", b.handleScreenPNG)
	mux.HandleFunc("/api/debug/drop", b.handleDebugDrop)
	mux.HandleFunc("/api/cert", b.handleCert)
	mux.HandleFunc("/api/smartcard", b.handleSmartcard)
	mux.HandleFunc("/api/vm/mount", b.handleVMMount)
	mux.HandleFunc("/api/vm/unmount", b.handleVMUnmount)
	mux.HandleFunc("/api/vm/status", b.handleVMStatus)
	mux.HandleFunc("/api/vm/upload", b.handleVMUpload)
	b.registerIPMIHandlers(mux)
	return mux
}

func (s *consoleServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// Keep form POST Origin headers intact while limiting referrers to this site.
	w.Header().Set("Referrer-Policy", "same-origin")

	if r.URL.Path == "/base.css" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		http.ServeFileFS(w, r, webFS, "web/base.css")
		return
	}

	s.mu.Lock()
	session := s.current
	s.mu.Unlock()
	valid := session != nil && session.ctx.Err() == nil
	queryAuth := valid && s.legacy && tokenMatches(r.URL.Query().Get("t"), session.token)
	authorized := queryAuth || (valid && session.hasCookie(r))

	switch r.URL.Path {
	case "/login":
		if !s.legacy {
			s.handleLogin(w, r, authorized)
			return
		}
	case "/logout":
		s.handleLogout(w, r, session, authorized)
		return
	}

	if authorized {
		session.requests.RLock()
		defer session.requests.RUnlock()
		authorized = session.ctx.Err() == nil
	}
	if !authorized {
		if !s.legacy && (r.URL.Path == "/" || r.URL.Path == "/index.html") {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		http.Error(w, "sign-in required", http.StatusUnauthorized)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead &&
		r.Header.Get("Origin") != "" && !sameOrigin(r) {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}
	if queryAuth {
		s.setCookie(w, r, session.token, session.expires, 0)
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(session.ctx, cancel)
	defer stop()
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.ContentLength != 0 {
		// A partially uploaded body must not keep a revoked session open.
		if deadline, ok := session.ctx.Deadline(); ok {
			controller := http.NewResponseController(w)
			_ = controller.SetReadDeadline(deadline)
			readStopped := make(chan struct{})
			stopRead := context.AfterFunc(session.ctx, func() {
				_ = controller.SetReadDeadline(time.Now())
				close(readStopped)
			})
			defer func() {
				if !stopRead() {
					<-readStopped
				}
				_ = controller.SetReadDeadline(time.Time{})
			}()
		}
	}
	session.handler.ServeHTTP(w, r.WithContext(ctx))
}

func (s *consoleServer) handleLogin(w http.ResponseWriter, r *http.Request, authorized bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost && !sameOrigin(r) {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}
	if authorized {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodGet {
		renderLogin(w, http.StatusOK, "")
		return
	}

	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(5 * time.Second))
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	err := r.ParseForm()
	_ = controller.SetReadDeadline(time.Time{})
	user, pass := r.PostForm.Get("username"), r.PostForm.Get("password")
	if err != nil || user == "" || pass == "" || len(user) > 96 || len(pass) > 96 {
		renderLogin(w, http.StatusBadRequest, "Enter a valid BMC username and password.")
		return
	}

	if !s.loginMu.TryLock() {
		renderLogin(w, http.StatusTooManyRequests, "A sign-in is in progress. Try again in a moment.")
		return
	}
	defer s.loginMu.Unlock()
	s.mu.Lock()
	busy := s.current != nil
	s.mu.Unlock()
	if busy {
		renderLogin(w, http.StatusConflict, "A console session is active or closing. Sign out in the other browser or wait for it to expire.")
		return
	}
	if time.Now().Before(s.nextLogin) {
		w.Header().Set("Retry-After", "1")
		renderLogin(w, http.StatusTooManyRequests, "Wait a moment and try signing in again.")
		return
	}

	session, err := s.openSession(user, pass)
	if err != nil {
		s.nextLogin = time.Now().Add(time.Second)
		if errors.Is(err, apcp.ErrKVMLoginRejected) {
			renderLogin(w, http.StatusUnauthorized, "The BMC rejected the sign-in. Check your credentials and KVM access.")
		} else {
			log.Printf("beefkvm: browser sign-in: %v", err)
			renderLogin(w, http.StatusBadGateway, "Could not start the BMC console. Check that the BMC is reachable and try again.")
		}
		return
	}
	if r.Context().Err() != nil {
		session.cancel()
		return
	}
	s.setCookie(w, r, session.token, session.expires, 0)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *consoleServer) handleLogout(w http.ResponseWriter, r *http.Request, session *consoleSession, authorized bool) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !sameOrigin(r) {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}
	if authorized && !s.legacy {
		session.cancel()
	}
	s.setCookie(w, r, "", time.Time{}, -1)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func renderLogin(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'; form-action 'self'")
	w.WriteHeader(status)
	if err := loginPage.Execute(w, message); err != nil {
		log.Printf("beefkvm: login page: %v", err)
	}
}

func (s *consoleServer) setCookie(w http.ResponseWriter, r *http.Request, token string, expires time.Time, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/", Expires: expires, MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.secureCookie || r.TLS != nil,
	})
}

func (s *consoleSession) hasCookie(r *http.Request) bool {
	cookie, err := r.Cookie(sessionCookie)
	return err == nil && tokenMatches(cookie.Value, s.token)
}

func tokenMatches(value, token string) bool {
	return subtle.ConstantTimeCompare([]byte(value), []byte(token)) == 1
}

// Compare the browser's Origin host with the public Host preserved by a proxy.
func sameOrigin(r *http.Request) bool {
	origin, err := url.Parse(r.Header.Get("Origin"))
	return err == nil && (origin.Scheme == "http" || origin.Scheme == "https") &&
		origin.Host == r.Host
}
