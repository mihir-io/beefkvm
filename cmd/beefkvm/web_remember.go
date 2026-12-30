package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/zheng1/beefkvm/internal/apcp"
)

const (
	rememberCookie   = "__Host-beefkvm-device"
	rememberLifetime = 30 * 24 * time.Hour
)

var errInvalidDevice = errors.New("invalid or expired remembered device")

type rememberedDevice struct {
	User    string
	Pass    string
	Expires time.Time
}

func prepareRememberFile(path string, cfg bridgeConfig) (string, error) {
	if path == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		target := sha256.Sum256(rememberContext(cfg))
		path = filepath.Join(dir, "beefkvm", fmt.Sprintf("device-%x", target[:16]))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", err
	}
	return path, nil
}

func rememberContext(cfg bridgeConfig) []byte {
	return []byte("beefkvm-remember-v1\x00" + cfg.addr + "\x00" + cfg.pin)
}

func (s *consoleServer) canRemember(r *http.Request) bool {
	return s.rememberFile != "" && (r.TLS != nil || s.secureCookie)
}

func setRememberCookie(w http.ResponseWriter, token string, expires time.Time, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: rememberCookie, Value: token, Path: "/", Expires: expires, MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
}

func rememberCipher(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// updateRememberedDevice replaces the saved sign-in after a verified manual
// login. The browser holds the encryption key. The server stores ciphertext.
// The caller holds loginMu for all changes to the file.
func (s *consoleServer) updateRememberedDevice(w http.ResponseWriter, r *http.Request, user, pass string, remember bool) error {
	if s.rememberFile == "" {
		return nil
	}
	if !remember {
		if s.canRemember(r) {
			if _, err := r.Cookie(rememberCookie); err == nil {
				setRememberCookie(w, "", time.Time{}, -1)
			}
		}
		return s.forgetDevice()
	}

	key := make([]byte, 32)
	rand.Read(key)
	aead, err := rememberCipher(key)
	if err != nil {
		return err
	}
	expires := time.Now().Add(rememberLifetime)
	data, err := json.Marshal(rememberedDevice{User: user, Pass: pass, Expires: expires})
	if err != nil {
		return err
	}
	encrypted := aead.Seal(nil, nil, data, rememberContext(s.config))
	temp, err := os.CreateTemp(filepath.Dir(s.rememberFile), ".device-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	_, writeErr := temp.Write(encrypted)
	if err := errors.Join(writeErr, temp.Sync(), temp.Close()); err != nil {
		return err
	}
	if err := os.Rename(temp.Name(), s.rememberFile); err != nil {
		return err
	}
	setRememberCookie(w, base64.RawURLEncoding.EncodeToString(key), expires, 0)
	return nil
}

func (s *consoleServer) readRememberedDevice(r *http.Request) (rememberedDevice, error) {
	var device rememberedDevice
	cookie, err := r.Cookie(rememberCookie)
	if err != nil {
		return device, errInvalidDevice
	}
	key, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil || len(key) != 32 {
		return device, errInvalidDevice
	}
	encrypted, err := os.ReadFile(s.rememberFile)
	if errors.Is(err, os.ErrNotExist) {
		return device, errInvalidDevice
	}
	if err != nil {
		return device, err
	}
	aead, err := rememberCipher(key)
	if err != nil {
		return device, err
	}
	data, err := aead.Open(nil, nil, encrypted, rememberContext(s.config))
	if err != nil || json.Unmarshal(data, &device) != nil || !time.Now().Before(device.Expires) {
		return rememberedDevice{}, errInvalidDevice
	}
	return device, nil
}

func (s *consoleServer) forgetDevice() error {
	err := os.Remove(s.rememberFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *consoleServer) revokeRememberedDevice(r *http.Request, session *consoleSession, authorized bool) error {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	s.mu.Lock()
	current := s.current
	s.mu.Unlock()
	device, err := s.readRememberedDevice(r)
	if err == nil {
		// Cancel a resumption that raced with sign-out from the same device.
		if current != nil && device.User == current.bridge.user && tokenMatches(device.Pass, current.bridge.pass) {
			current.cancel()
		}
		return s.forgetDevice()
	}
	// A late logout from a superseded browser leaves the replacement's
	// saved sign-in intact.
	if authorized && current == session {
		return s.forgetDevice()
	}
	if !errors.Is(err, errInvalidDevice) {
		return err
	}
	return nil
}

// restoreRememberedDevice only attempts a BMC login from a page navigation.
// The remembered device can resume its own session or open an idle console.
func (s *consoleServer) restoreRememberedDevice(w http.ResponseWriter, r *http.Request) (bool, string) {
	if !s.canRemember(r) || (r.Header.Get("Sec-Fetch-Dest") != "" && r.Header.Get("Sec-Fetch-Dest") != "document") {
		return false, ""
	}
	if _, err := r.Cookie(rememberCookie); err != nil || !s.loginMu.TryLock() {
		return false, ""
	}
	defer s.loginMu.Unlock()

	device, err := s.readRememberedDevice(r)
	if errors.Is(err, errInvalidDevice) {
		setRememberCookie(w, "", time.Time{}, -1)
		return false, ""
	}
	if err != nil {
		log.Printf("beefkvm: read remembered device: %v", err)
		return false, "Could not load saved sign-in."
	}

	s.mu.Lock()
	session := s.current
	s.mu.Unlock()
	if session != nil && session.ctx.Err() == nil {
		if device.User != session.bridge.user || !tokenMatches(device.Pass, session.bridge.pass) {
			return false, ""
		}
	} else {
		if time.Now().Before(s.nextLogin) {
			return false, "Wait a moment and try signing in again."
		}
		session, err = s.openSession(r.Context(), device.User, device.Pass)
		if err != nil {
			s.nextLogin = time.Now().Add(time.Second)
			if errors.Is(err, apcp.ErrKVMLoginRejected) && !errors.Is(err, apcp.ErrKVMChannelBusy) {
				if err := s.forgetDevice(); err != nil {
					log.Printf("beefkvm: remove rejected remembered device: %v", err)
				}
				setRememberCookie(w, "", time.Time{}, -1)
				return false, "The BMC rejected saved sign-in. Enter your current credentials."
			}
			log.Printf("beefkvm: remembered sign-in: %v", err)
			return false, "Could not resume saved sign-in. Try again in a moment."
		}
		if r.Context().Err() != nil {
			session.cancel()
			return true, ""
		}
	}
	s.setCookie(w, r, session.token, session.expires, 0)
	http.Redirect(w, r, "/", http.StatusSeeOther)
	return true, ""
}
