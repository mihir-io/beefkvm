package ipmi

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Client is the high-level entry point used by both the CLI and the web
// bridge. It owns a Session and serializes access. Safe for concurrent
// use — internal RMCP+ session sequence numbers require ordering.
type Client struct {
	mu   sync.Mutex
	sess *Session
	ctx  context.Context
	host string
	user string
	pass string

	closed    bool
	retryAt   time.Time
	reopenErr error
}

// Open dials the BMC and completes the RAKP handshake. Returns an
// authenticated Client, or an error whose text includes the RAKP2/4
// status code when the handshake was rejected.
func Open(host, user, pass string) (*Client, error) {
	return OpenContext(context.Background(), host, user, pass)
}

// OpenContext ties the client and any reconnections to the caller's session.
func OpenContext(ctx context.Context, host, user, pass string) (*Client, error) {
	s, err := dial(ctx, host, user, pass)
	if err != nil {
		return nil, err
	}
	return &Client{sess: s, ctx: ctx, host: host, user: user, pass: pass}, nil
}

// Close terminates the IPMI session (sends Close Session best-effort)
// and closes the UDP socket.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.sess == nil {
		return nil
	}
	err := c.sess.Close()
	c.sess = nil
	return err
}

// PowerOn asserts chassis power. No-op (returns cc=0x00) if already on.
func (c *Client) PowerOn() error {
	return c.chassisControl(ChassisUp)
}

// PowerOff cuts chassis power immediately (hard off).
func (c *Client) PowerOff() error {
	return c.chassisControl(ChassisDown)
}

// PowerReset issues a hard reset (equivalent to front-panel reset button).
func (c *Client) PowerReset() error {
	return c.chassisControl(ChassisReset)
}

// PowerSoftShutdown asks the OS to shut down cleanly via ACPI.
func (c *Client) PowerSoftShutdown() error {
	return c.chassisControl(ChassisSoft)
}

// PowerCycle powers the chassis down and back up.
func (c *Client) PowerCycle() error {
	return c.chassisControl(ChassisCycle)
}

// SetOneTimeBoot programs a next-boot override. The BMC clears the
// override after one boot.
func (c *Client) SetOneTimeBoot(dev string) error {
	var b BootDevice
	switch strings.ToLower(dev) {
	case "none":
		b = BootNoOverride
	case "pxe":
		b = BootPXE
	case "hdd", "disk":
		b = BootHDD
	case "cd", "cdrom", "dvd":
		b = BootCD
	case "bios", "setup":
		b = BootBIOS
	default:
		return fmt.Errorf("ipmi: unknown boot device %q", dev)
	}
	return c.setBootDevice(b)
}

// Send issues an arbitrary IPMI request over the authenticated session.
// The returned slice is the response body with the completion code
// prepended as byte[0] (matching the convention used by the SDR/SEL/
// sensor readers): callers should check resp[0] == 0 before parsing.
// Serialised through c.mu so it's safe to call from multiple goroutines
// (e.g. the /api/sensors and /api/power handlers concurrently).
func (c *Client) Send(netFn, cmd byte, data []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ctx == nil {
		return nil, fmt.Errorf("ipmi: session closed")
	}
	if err := c.ctx.Err(); err != nil {
		return nil, err
	}
	if c.sess == nil {
		if time.Now().Before(c.retryAt) {
			return nil, c.reopenErr
		}
		s, err := dial(c.ctx, c.host, c.user, c.pass)
		if err != nil {
			// A sensor sweep can issue many requests in quick succession.
			c.retryAt = time.Now().Add(2 * time.Second)
			c.reopenErr = err
			return nil, err
		}
		c.sess = s
		c.reopenErr = nil
	}
	cc, out, err := c.sess.rawCall(netFn, cmd, data)
	if err != nil {
		if errors.Is(err, errNoResponse) {
			// The BMC may have discarded this session. Release the socket so
			// the next caller can authenticate again. The timed-out command
			// may have executed, so don't send it on the new session.
			_ = c.sess.conn.Close()
			c.sess = nil
		}
		return nil, err
	}
	// Prepend completion code so all downstream parsers use a single
	// shape (resp[0]=cc, resp[1:]=body).
	resp := make([]byte, 1+len(out))
	resp[0] = cc
	copy(resp[1:], out)
	return resp, nil
}
