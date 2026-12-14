package openvpn

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/tls"
)

// Exercise the same control packets, TLS and KM2 records as a real server,
// including reconnecting over a new packet pair for dynamic challenges.
func testLoginServer(t *testing.T, ctx context.Context, server *memoryPacketIO,
	cert tls.Certificate, user, pass string) *tls.Conn {
	t.Helper()
	raw, err := server.ReadPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reset, _, _, err := DecodeControlPacket(nil, raw)
	if err != nil {
		t.Fatal(err)
	}
	control := NewControlChannel(server, nil, SessionID{1, 2, 3, 4, 5, 6, 7, 8})
	control.SetRemoteSessionID(reset.LocalSession)
	control.MarkReceived(reset.MessageID)
	control.QueueAck(reset.MessageID)
	if _, err := control.Send(ctx, PControlHardResetServerV2, nil); err != nil {
		t.Fatal(err)
	}
	conn := NewControlConn(control)
	t.Cleanup(func() { _ = conn.Close() })
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	s := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
	if err := s.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	var km bytes.Buffer
	for !clientKeyMethodComplete(km.Bytes()) {
		buf := make([]byte, 1024)
		n, err := s.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		km.Write(buf[:n])
	}
	at := 4 + 1 + keySourcePreMasterSize + 2*keySourceRandomSize
	_, at, err = readOpenVPNString(km.Bytes(), at)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{user, pass} {
		var got string
		got, at, err = readOpenVPNString(km.Bytes(), at)
		if err != nil || got != want {
			t.Fatal("unexpected authentication field")
		}
	}
	peer, _, err := readOpenVPNString(km.Bytes(), at)
	if err != nil || !strings.Contains(peer, "IV_SSO=crtext\n") {
		t.Fatal("missing CR_TEXT advertisement")
	}
	if _, err := s.Write(marshalTestServerKeyMethod(t)); err != nil {
		t.Fatal(err)
	}
	expectControlText(t, s, PushRequest)
	return s
}

func expectControlText(t *testing.T, conn *tls.Conn, want string) {
	t.Helper()
	msg := make([]byte, len(want)+1)
	if _, err := io.ReadFull(conn, msg); err != nil || string(msg) != want+"\x00" {
		t.Fatalf("unexpected control response (read error: %v)", err)
	}
}

func TestInteractiveLogin(t *testing.T) {
	for _, mode := range []string{"plain", "CRV1", "CR_TEXT", "cancel", "rejected", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cert, ca := newTestTLSServerCertificate(t)
			cfg := &ClientConfig{RemoteHost: "server.invalid", RemotePort: 1194, Proto: ProtoUDP,
				Username: "sample", Password: "test-only", CA: ca, Cipher: CipherAES128GCM, Auth: AuthSHA256}
			asked := 0
			if mode != "plain" {
				cfg.Password = ""
				if mode != "CRV1" {
					cfg.Username = ""
				}
			}
			credentials := func(context.Context) (string, string, error) { asked++; return "sample", "test-only", nil }
			if err := cfg.Prepare(); err != nil {
				t.Fatal(err)
			}
			prompts := 0
			prompt := func(ctx context.Context, req ChallengeRequest) (string, error) {
				prompts++
				if (mode == "CRV1" && req.Method != "CRV1") || (mode != "CRV1" && req.Method != "CR_TEXT") {
					t.Error("incorrect challenge type")
				}
				if req.Node != "test" || req.Server != "server.invalid:1194" || req.Prompt != "Code: please" {
					t.Error("incorrect prompt details")
				}
				if mode == "cancel" {
					return "", ErrChallengeCanceled
				}
				return "test-response", nil
			}
			servers := make(chan *memoryPacketIO, 2)
			open := func(ctx context.Context) (PacketIO, error) {
				local, remote := newMemoryPacketPair()
				servers <- remote
				readCtx, stop := context.WithCancel(context.Background())
				return &controlIOPacketAdapter{io: local, ctx: readCtx, cancel: stop}, nil
			}
			next := func() *memoryPacketIO {
				select {
				case server := <-servers:
					return server
				case <-ctx.Done():
					t.Fatal("expected another connection")
					return nil
				}
			}
			done := make(chan error, 1)
			go func() {
				client, _, err := DialWithCredentials(ctx, cfg, "test", prompt, credentials, open)
				if client != nil {
					if client.challenge != nil {
						t.Error("interactive callbacks retained after login")
					}
					if client.authPass != "test-only" {
						t.Error("one-time credential retained")
					}
					_ = client.Close()
				}
				done <- err
			}()
			server := testLoginServer(t, ctx, next(), cert, "sample", "test-only")
			send := func(msg string) {
				t.Helper()
				if _, err := server.Write([]byte(msg)); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "CRV1":
				send("AUTH_FAILED,CRV1:R:opaque:c2FtcGxl:Code: please\x00")
				server = testLoginServer(t, ctx, next(), cert, "sample", "CRV1::opaque::test-response")
			case "CR_TEXT", "cancel", "rejected", "repeat":
				send("AUTH_PENDING,timeout 30\x00INFO_PRE,CR_")
				send("TEXT:R:Code: please\x00")
				if mode != "cancel" {
					expectControlText(t, server, "CR_RESPONSE,"+base64.StdEncoding.EncodeToString([]byte("test-response")))
				}
			}
			if mode == "rejected" {
				send("AUTH_FAILED,private reason\x00")
			} else if mode == "repeat" {
				send("INFO_PRE,CR_TEXT:R:Code: please\x00")
			} else if mode != "cancel" {
				send("PUSH_REPLY,ifconfig 10.8.0.6 10.8.0.5,cipher AES-128-GCM\x00")
			}
			select {
			case err := <-done:
				if mode == "plain" && asked != 0 || mode != "plain" && (asked != 1 || cfg.Password != "") {
					t.Fatal("unexpected credential lifecycle")
				}
				var expected error
				switch mode {
				case "cancel":
					expected = ErrChallengeCanceled
				case "rejected":
					expected = errAuthFailed
					if err != nil && strings.Contains(err.Error(), "private") {
						t.Fatal("authentication reason was exposed")
					}
				case "repeat":
					expected = errInvalidChallenge
				}
				if !errors.Is(err, expected) {
					t.Fatalf("login: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("login did not finish")
			}
			want := 1
			if mode == "plain" {
				want = 0
			}
			if prompts != want || len(servers) != 0 {
				t.Fatal("unexpected additional login or prompt")
			}
		})
	}
}

func TestChallengeLimits(t *testing.T) {
	for _, raw := range []string{"R:state", "R::c2FtcGxl:prompt", "R:state:?!:prompt"} {
		if !errors.Is(parseDynamicChallenge(raw), errInvalidChallenge) {
			t.Error("malformed challenge accepted")
		}
	}
	err := controlMessageError([]byte("AUTH_FAILED,CRV1:R:opaque:c2FtcGxl:private prompt\x00"))
	if !errors.Is(err, errAuthFailed) || strings.Contains(err.Error(), "opaque") || strings.Contains(err.Error(), "private") {
		t.Fatal("dynamic challenge leaked into error")
	}
	calls := 0
	x := challengeExchange{handler: func(ctx context.Context, req ChallengeRequest) (string, error) {
		calls++
		return "test-response", nil
	}}
	if _, err := x.ask(context.Background(), "CRV1", "expired", time.Now().Add(-time.Second)); !errors.Is(err, context.DeadlineExceeded) || calls != 0 {
		t.Fatal("expired challenge prompted")
	}
	x.answered = false
	if _, err := x.ask(context.Background(), "CRV1", "first", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.ask(context.Background(), "CRV1", "repeat", time.Time{}); err == nil || calls != 1 {
		t.Fatal("repeated challenge prompted twice")
	}
}
