package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/zheng1/beefkvm/internal/apcp"
)

func TestBrowserSessions(t *testing.T) {
	for _, end := range []string{"logout", "expiry", "takeover", "takeover-other-account"} {
		t.Run(end, func(t *testing.T) {
			lifetime := time.Hour
			if end == "expiry" {
				lifetime = 2 * time.Second
			}
			addr, bmcLogins := mockBMC(t, end != "takeover-other-account")
			app := &consoleServer{
				config:   bridgeConfig{addr: addr, host: "localhost", width: 32, height: 24},
				lifetime: lifetime,
			}
			server := httptest.NewUnstartedServer(app)
			useTLS := end == "takeover"
			var transport *http.Transport
			dialer := *websocket.DefaultDialer
			if useTLS {
				cert, err := webCertificate("", "", server.Listener.Addr().String(), "arch-bmc.mgmt,192.168.3.2")
				if err != nil {
					t.Fatal(err)
				}
				server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
				server.StartTLS()
				for _, host := range []string{"arch-bmc.mgmt", "192.168.3.2"} {
					if err := server.Certificate().VerifyHostname(host); err != nil {
						t.Error(err)
					}
				}
				roots := x509.NewCertPool()
				roots.AddCert(server.Certificate())
				dialer.TLSClientConfig = &tls.Config{RootCAs: roots}
				transport = &http.Transport{TLSClientConfig: dialer.TLSClientConfig}
				defer transport.CloseIdleConnections()
			} else {
				server.Start()
			}
			defer server.Close()
			t.Cleanup(func() {
				app.mu.Lock()
				session := app.current
				app.mu.Unlock()
				if session != nil {
					session.cancel()
					select {
					case <-session.done:
					case <-time.After(5 * time.Second):
						t.Error("timed out closing the test BMC session")
					}
				}
			})
			client := &http.Client{
				Timeout: 5 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			if transport != nil {
				client.Transport = transport
			}
			request := func(method, path string, fields url.Values, cookie *http.Cookie, status int) *http.Response {
				t.Helper()
				r, err := http.NewRequest(method, server.URL+path, strings.NewReader(fields.Encode()))
				if err != nil {
					t.Fatal(err)
				}
				if method == http.MethodPost {
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					r.Header.Set("Origin", server.URL)
				}
				if cookie != nil {
					r.AddCookie(cookie)
				}
				resp, err := client.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != status {
					t.Fatalf("%s %s: got %d, want %d", method, path, resp.StatusCode, status)
				}
				if path == "/login" && status == http.StatusOK && !strings.Contains(string(body), "Sign in to the BMC") {
					t.Fatal("login form is missing")
				}
				return resp
			}
			skipCooldown := func() {
				app.loginMu.Lock()
				app.nextLogin = time.Time{}
				app.loginMu.Unlock()
			}

			resp := request(http.MethodGet, "/", nil, nil, http.StatusSeeOther)
			if resp.Header.Get("Location") != "/login" {
				t.Fatal("anonymous browser did not redirect to the login form")
			}
			request(http.MethodGet, "/login", nil, nil, http.StatusOK)
			for _, path := range []string{"/api/screen.png", "/api/power/status", "/ws", "/ws/sol"} {
				request(http.MethodGet, path, nil, nil, http.StatusUnauthorized)
			}

			fields := url.Values{"username": {"operator"}, "password": {"valid-password"}}
			if end == "logout" {
				bad := url.Values{"username": {"operator"}, "password": {"bad-password"}}
				resp = request(http.MethodPost, "/login", bad, nil, http.StatusUnauthorized)
				if len(resp.Cookies()) != 0 {
					t.Fatal("the BMC rejected the login but the app issued a session")
				}
				// Skip the cooldown so the success path does not depend on wall-clock timing.
				skipCooldown()
			}
			resp = request(http.MethodPost, "/login", fields, nil, http.StatusSeeOther)
			cookies := resp.Cookies()
			if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode ||
				cookies[0].Expires.IsZero() {
				t.Fatal("sign-in did not set a persistent HttpOnly, SameSite cookie")
			}
			cookie := cookies[0]
			if cookie.Secure != useTLS {
				t.Fatalf("session cookie Secure = %v, want %v", cookie.Secure, useTLS)
			}

			for range 2 {
				request(http.MethodGet, "/", nil, cookie, http.StatusOK)
			}
			request(http.MethodGet, "/api/session", nil, cookie, http.StatusNoContent)
			request(http.MethodGet, "/api/screen.png", nil, cookie, http.StatusOK)
			request(http.MethodGet, "/api/session?t="+cookie.Value, nil, nil, http.StatusUnauthorized)

			headers := http.Header{"Origin": {server.URL}, "Cookie": {cookie.String()}}
			conn, _, err := dialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/ws", headers)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, msg, err := conn.ReadMessage(); err != nil || !strings.HasPrefix(string(msg), "IKVM") {
				t.Fatalf("could not receive a signed-in KVM frame: %v", err)
			}

			if end == "logout" {
				request(http.MethodPost, "/logout", nil, cookie, http.StatusSeeOther)
			}
			if end == "takeover" || end == "takeover-other-account" {
				bad := url.Values{"username": {"operator"}, "password": {"bad-password"}}
				resp = request(http.MethodPost, "/login", bad, nil, http.StatusUnauthorized)
				if len(resp.Cookies()) != 0 {
					t.Fatal("a rejected login issued a session during takeover")
				}
				request(http.MethodGet, "/api/session", nil, cookie, http.StatusNoContent)
				skipCooldown()

				other := url.Values{"username": {"other-operator"}, "password": {"valid-password"}}
				if end == "takeover" {
					// This BMC needs its current channel freed first. A login with
					// different credentials must not be allowed to force that.
					request(http.MethodPost, "/login", other, nil, http.StatusConflict)
					request(http.MethodGet, "/api/session", nil, cookie, http.StatusNoContent)
					skipCooldown()
				} else {
					fields = other
				}
				resp = request(http.MethodPost, "/login", fields, nil, http.StatusSeeOther)
				replacement := resp.Cookies()
				if len(replacement) != 1 || replacement[0].Value == cookie.Value {
					t.Fatal("takeover did not issue a new session cookie")
				}
				if got := bmcLogins.Load(); got != 2 {
					t.Fatalf("expected the BMC to authenticate each new session, got %d successful logins", got)
				}
				request(http.MethodGet, "/api/screen.png", nil, replacement[0], http.StatusOK)
				request(http.MethodPost, "/logout", nil, cookie, http.StatusSeeOther)
				request(http.MethodGet, "/api/session", nil, replacement[0], http.StatusNoContent)
			}
			if _, _, err := conn.ReadMessage(); err == nil {
				t.Fatal("video WebSocket remained open after session ended")
			} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				t.Fatal("timed out waiting for the video WebSocket to close")
			}
			request(http.MethodGet, "/api/session", nil, cookie, http.StatusUnauthorized)
			request(http.MethodGet, "/", nil, cookie, http.StatusSeeOther)
		})
	}
}

func mockBMC(t *testing.T, singleChannel bool) (string, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	var channel sync.Mutex
	var logins atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				request := make([]byte, apcp.SessionRequestLen)
				if _, err := io.ReadFull(conn, request); err != nil {
					return
				}
				setup := make([]byte, apcp.SessionRequestLen)
				copy(setup, request[:8])
				binary.BigEndian.PutUint16(setup[8:10], apcp.SessionSetupStatusOK)
				setup[12] = 1
				if _, err := conn.Write(setup); err != nil {
					return
				}
				login, err := apcp.ReadAVPTFrame(conn)
				if err != nil || len(login.Payload) < 194 {
					return
				}
				reply := make([]byte, 10)
				reply[3] = 1 // use the primary connection for video
				passLen := int(login.Payload[97])
				if passLen > 96 || string(login.Payload[98:98+passLen]) != "valid-password" {
					reply[0] = 2 // invalid password
				} else if singleChannel {
					if !channel.TryLock() {
						reply[0] = 4 // channel in use
					} else {
						defer channel.Unlock()
					}
				}
				if reply[0] == 0 {
					logins.Add(1)
				}
				if _, err := conn.Write((apcp.AVPTFrame{ID: 33536, Payload: reply}).Encode()); err != nil {
					return
				}
				if reply[0] != 0 {
					return
				}
				io.Copy(io.Discard, conn)
			}()
		}
	}()
	return listener.Addr().String(), &logins
}
