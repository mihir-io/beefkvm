package main

import (
	"bytes"
	"encoding/json"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRememberedDevice(t *testing.T) {
	addr, logins := mockBMC(t, true)
	file := filepath.Join(t.TempDir(), "device")
	start := func() (*consoleServer, *httptest.Server) {
		app := &consoleServer{
			config:   bridgeConfig{addr: addr, host: "localhost", width: 32, height: 24},
			lifetime: time.Hour, rememberFile: file,
		}
		server := httptest.NewTLSServer(app)
		server.Client().CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		t.Cleanup(server.Close)
		return app, server
	}
	app, server := start()
	request := func(method, path string, form url.Values, status int, cookies ...*http.Cookie) *http.Response {
		t.Helper()
		r, err := http.NewRequest(method, server.URL+path, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", server.URL)
		}
		resp, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		if resp.StatusCode != status {
			t.Fatalf("%s %s returned %d, want %d", method, path, resp.StatusCode, status)
		}
		return resp
	}
	stopSession := func() {
		app.mu.Lock()
		current := app.current
		app.mu.Unlock()
		if current != nil {
			current.cancel()
			select {
			case <-current.done:
			case <-time.After(5 * time.Second):
				t.Fatal("BMC session did not close")
			}
		}
	}
	defer stopSession()
	findCookie := func(resp *http.Response, name string) *http.Cookie {
		t.Helper()
		for _, cookie := range resp.Cookies() {
			if cookie.Name == name {
				return cookie
			}
		}
		t.Fatalf("response lacks %s cookie", name)
		return nil
	}

	login := request(http.MethodGet, "/login", nil, http.StatusOK)
	html, err := io.ReadAll(login.Body)
	if err != nil || !bytes.Contains(html, []byte(`name="remember" type="checkbox"`)) {
		t.Fatalf("HTTPS sign-in form lacks the remember checkbox: %v", err)
	}
	fields := url.Values{"username": {"operator"}, "password": {"valid-password"}, "remember": {"on"}}
	login = request(http.MethodPost, "/login", fields, http.StatusSeeOther)
	device := findCookie(login, rememberCookie)
	if !device.HttpOnly || !device.Secure || device.Path != "/" ||
		device.SameSite != http.SameSiteStrictMode || time.Until(device.Expires) < 29*24*time.Hour {
		t.Fatal("remembered device cookie lacks its expected security attributes or expiry")
	}
	data, err := os.ReadFile(file)
	if err != nil || len(data) == 0 || bytes.Contains(data, []byte(fields.Get("password"))) {
		t.Fatalf("expected encrypted credentials on disk: %v", err)
	}

	stopSession()
	server.Close()
	app, server = start()
	fake := *device
	fake.Value = strings.Repeat("A", len(device.Value))
	request(http.MethodGet, "/login", nil, http.StatusOK, &fake)
	request(http.MethodGet, "/api/session", nil, http.StatusUnauthorized, device)
	request(http.MethodGet, "/", nil, http.StatusSeeOther, device)
	restored := request(http.MethodGet, "/login", nil, http.StatusSeeOther, device)
	session := findCookie(restored, sessionCookie)
	request(http.MethodGet, "/", nil, http.StatusOK, session)
	if got := logins.Load(); got != 2 {
		t.Fatalf("restart should require a fresh BMC login, got %d logins", got)
	}

	// A successful manual sign-in on another device revokes the previous grant.
	delete(fields, "remember")
	replacement := request(http.MethodPost, "/login", fields, http.StatusSeeOther)
	session = findCookie(replacement, sessionCookie)
	request(http.MethodGet, "/login", nil, http.StatusOK, device)
	request(http.MethodPost, "/logout", nil, http.StatusSeeOther, session)
	stopSession()

	fields.Set("remember", "on")
	login = request(http.MethodPost, "/login", fields, http.StatusSeeOther)
	device = findCookie(login, rememberCookie)
	session = findCookie(login, sessionCookie)
	resp := request(http.MethodPost, "/logout", nil, http.StatusSeeOther, session, device)
	if findCookie(resp, rememberCookie).MaxAge >= 0 {
		t.Fatal("sign-out did not clear the remembered device cookie")
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("sign-out left remembered credentials on the server: %v", err)
	}
	request(http.MethodGet, "/login", nil, http.StatusOK, device)
}

func TestInstallAssetsBeforeSignIn(t *testing.T) {
	app := &consoleServer{}
	manifest := httptest.NewRecorder()
	app.ServeHTTP(manifest, httptest.NewRequest(http.MethodGet, "/manifest.webmanifest", nil))
	if manifest.Code != http.StatusOK || manifest.Header().Get("Content-Type") != "application/manifest+json" {
		t.Fatalf("manifest is unavailable before sign-in: %d", manifest.Code)
	}
	var info struct {
		StartURL string `json:"start_url"`
		Display  string `json:"display"`
		Icons    []struct{ Src string }
	}
	if err := json.Unmarshal(manifest.Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	if info.StartURL != "/" || info.Display != "standalone" || len(info.Icons) != 2 {
		t.Fatal("manifest must launch the console as a standalone app with both icons")
	}
	for i, size := range []int{192, 512} {
		icon := httptest.NewRecorder()
		app.ServeHTTP(icon, httptest.NewRequest(http.MethodGet, info.Icons[i].Src, nil))
		cfg, err := png.DecodeConfig(icon.Body)
		if icon.Code != http.StatusOK || err != nil || cfg.Width != size || cfg.Height != size {
			t.Fatalf("missing or invalid %d-pixel app icon: %v", size, err)
		}
	}
}
