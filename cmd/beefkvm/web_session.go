package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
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
	rememberFile string
	secureCookie bool
	legacy       bool

	loginMu   sync.Mutex // serializes logins and remembered-device changes
	nextLogin time.Time
	mu        sync.Mutex
	current   *consoleSession
}

type consoleSession struct {
	token    string
	expires  time.Time
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	bridge   *bridge
	handler  http.Handler
	requests sync.RWMutex
}

func (s *consoleServer) openSession(ctx context.Context, user, pass string) (*consoleSession, error) {
	b, err := s.openBridge(ctx, user, pass)
	if err != nil {
		return nil, err
	}

	var token [32]byte
	rand.Read(token[:])
	session := &consoleSession{
		token: hex.EncodeToString(token[:]), handler: b.handler(),
		done: make(chan struct{}), bridge: b,
	}
	if s.legacy {
		session.ctx, session.cancel = context.WithCancel(context.Background())
	} else {
		session.expires = time.Now().Add(s.lifetime)
		session.ctx, session.cancel = context.WithDeadline(context.Background(), session.expires)
	}
	if b.ipmi != nil {
		b.ipmi.ctx = session.ctx
	}

	s.mu.Lock()
	s.current = session
	s.mu.Unlock()
	go func() {
		defer close(session.done)
		b.run(session.ctx)
		// Cancellation stops streams and prevents new requests. Wait for
		// existing handlers before closing media and IPMI resources.
		session.requests.Lock()
		b.close()
		session.requests.Unlock()
		s.mu.Lock()
		if s.current == session {
			s.current = nil
		}
		s.mu.Unlock()
	}()
	return session, nil
}

// openBridge is called during startup or with loginMu held. A different
// account must authenticate on a KVM channel before it can revoke the old
// session. The active account can free its channel first, but always has to
// authenticate again before a new browser session is issued.
func (s *consoleServer) openBridge(ctx context.Context, user, pass string) (*bridge, error) {
	s.mu.Lock()
	previous := s.current
	s.mu.Unlock()
	b := s.config.newBridge(user, pass, !s.legacy)

	var primary *apcp.Session
	defer func() {
		if primary != nil {
			primary.Conn.Close()
		}
	}()
	if previous != nil && previous.ctx.Err() == nil &&
		(user != previous.bridge.user || !tokenMatches(pass, previous.bridge.pass)) {
		var err error
		primary, err = b.loginBMC()
		if err != nil {
			return nil, fmt.Errorf("BMC connect: %w", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if previous != nil {
		previous.cancel()
		select {
		case <-previous.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if primary == nil {
		var err error
		if previous == nil {
			primary, err = b.loginBMC()
		} else {
			primary, err = b.loginAfterHandoff(ctx)
		}
		if err != nil {
			return nil, fmt.Errorf("BMC connect: %w", err)
		}
	}
	err := b.startBMC(primary)
	primary = nil
	if err != nil {
		return nil, fmt.Errorf("BMC connect: %w", err)
	}
	if s.config.iso != "" {
		if err := b.mountISOSubchannel(s.config.iso); err != nil {
			b.teardownSession()
			return nil, fmt.Errorf("mount ISO: %w", err)
		}
		log.Printf("beefkvm: ISO mounted: %s", s.config.iso)
	}
	return b, nil
}

// Some BMCs take time to release the KVM slot after its connection closes.
// Retry a busy slot during handoff without retrying rejected credentials.
func (b *bridge) loginAfterHandoff(ctx context.Context) (*apcp.Session, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	backoff := 2 * time.Second
	for {
		sess, err := b.loginBMC()
		if !errors.Is(err, apcp.ErrKVMChannelBusy) {
			return sess, err
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, err
		case <-timer.C:
		}
		if backoff < 8*time.Second {
			backoff *= 2
		}
	}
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

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		switch r.URL.Path {
		case "/manifest.webmanifest":
			w.Header().Set("Content-Type", "application/manifest+json")
			fallthrough
		case "/base.css", "/icon-192.png", "/icon-512.png":
			http.ServeFileFS(w, r, webFS, "web"+r.URL.Path)
			return
		}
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
	controller := http.NewResponseController(w)
	hasBody := r.Method != http.MethodGet && r.Method != http.MethodHead && r.ContentLength != 0
	if hasBody {
		if deadline, ok := session.ctx.Deadline(); ok {
			_ = controller.SetReadDeadline(deadline)
		}
		defer controller.SetReadDeadline(time.Time{})
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(session.ctx, func() {
		defer close(stopped)
		cancel()
		// End stalled uploads and response writes so they cannot hold up a
		// handoff. The WebSocket handlers close their hijacked sockets.
		if hasBody {
			_ = controller.SetReadDeadline(time.Now())
		}
		if r.URL.Path != "/ws" && r.URL.Path != "/ws/sol" {
			_ = controller.SetWriteDeadline(time.Now())
		}
	})
	defer func() {
		if !stop() {
			<-stopped
		}
	}()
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
		signedIn, message := s.restoreRememberedDevice(w, r)
		if !signedIn {
			s.renderLogin(w, r, http.StatusOK, message)
		}
		return
	}

	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(5 * time.Second))
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	err := r.ParseForm()
	_ = controller.SetReadDeadline(time.Time{})
	user, pass := r.PostForm.Get("username"), r.PostForm.Get("password")
	if err != nil || user == "" || pass == "" || len(user) > 96 || len(pass) > 96 {
		s.renderLogin(w, r, http.StatusBadRequest, "Enter a valid BMC username and password.")
		return
	}
	remember := r.PostForm.Get("remember") == "on"
	if remember && !s.canRemember(r) {
		s.renderLogin(w, r, http.StatusBadRequest, "Remembering a device requires HTTPS and writable storage.")
		return
	}

	if !s.loginMu.TryLock() {
		s.renderLogin(w, r, http.StatusTooManyRequests, "A sign-in is in progress. Try again in a moment.")
		return
	}
	defer s.loginMu.Unlock()
	if time.Now().Before(s.nextLogin) {
		w.Header().Set("Retry-After", "1")
		s.renderLogin(w, r, http.StatusTooManyRequests, "Wait a moment and try signing in again.")
		return
	}

	session, err := s.openSession(r.Context(), user, pass)
	if err != nil {
		s.nextLogin = time.Now().Add(time.Second)
		if errors.Is(err, apcp.ErrKVMChannelBusy) {
			s.renderLogin(w, r, http.StatusConflict, "The BMC's KVM channel is busy. Close any other console using it and try again.")
		} else if errors.Is(err, apcp.ErrKVMLoginRejected) {
			s.renderLogin(w, r, http.StatusUnauthorized, "The BMC rejected the sign-in. Check your credentials and KVM access.")
		} else {
			log.Printf("beefkvm: browser sign-in: %v", err)
			s.renderLogin(w, r, http.StatusBadGateway, "Could not start the BMC console. Check that the BMC is reachable and try again.")
		}
		return
	}
	if r.Context().Err() != nil {
		session.cancel()
		return
	}
	if err := s.updateRememberedDevice(w, r, user, pass, remember); err != nil {
		session.cancel()
		log.Printf("beefkvm: update remembered device: %v", err)
		s.renderLogin(w, r, http.StatusServiceUnavailable, "Could not update saved sign-in. Try again in a moment.")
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
	if s.canRemember(r) {
		setRememberCookie(w, "", time.Time{}, -1)
		if err := s.revokeRememberedDevice(r, session, authorized); err != nil {
			log.Printf("beefkvm: remove remembered device: %v", err)
			s.renderLogin(w, r, http.StatusServiceUnavailable, "Signed out. Could not remove the saved sign-in from the server.")
			return
		}
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *consoleServer) renderLogin(w http.ResponseWriter, r *http.Request, status int, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'; form-action 'self'")
	w.WriteHeader(status)
	data := struct {
		Message     string
		CanRemember bool
	}{message, s.canRemember(r)}
	if err := loginPage.Execute(w, data); err != nil {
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
