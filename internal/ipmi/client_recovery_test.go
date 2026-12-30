package ipmi

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestClientDropsUnresponsiveSession(t *testing.T) {
	ctx := context.Background()
	client, _ := silentIPMIClient(t, ctx, 5*time.Millisecond)
	if _, err := client.PowerStatus(); !errors.Is(err, errNoResponse) {
		t.Fatalf("PowerStatus returned %v, want a transport timeout", err)
	}
	if client.sess != nil {
		t.Fatal("client kept the unresponsive session for future requests")
	}
}

func TestClientCancelStopsPendingRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, server := silentIPMIClient(t, ctx, time.Minute)
	result := make(chan error, 1)
	go func() {
		_, err := client.PowerStatus()
		result <- err
	}()
	if err := server.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := server.ReadFromUDP(make([]byte, 128)); err != nil {
		t.Fatalf("timed out waiting for the pending request: %v", err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("PowerStatus returned %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceling the browser session did not interrupt the IPMI read")
	}
}

func silentIPMIClient(t *testing.T, ctx context.Context, timeout time.Duration) (*Client, *net.UDPConn) {
	t.Helper()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	conn, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &Client{ctx: ctx, sess: &Session{ctx: ctx, conn: conn, timeout: timeout}}, server
}
