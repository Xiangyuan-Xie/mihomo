//go:build go1.25

package openvpn

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestDelayedConfirmation(t *testing.T) {
	t.Setenv("GODEBUG", "asynctimerchan=0")
	for _, mode := range []string{"CRV1", "CR_TEXT", "shortened"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
				defer cancel()
				cert, ca := newTestTLSServerCertificate(t)
				cfg := &ClientConfig{RemoteHost: "server.invalid", RemotePort: 1194, Proto: ProtoTCP, CA: ca, Cipher: CipherAES128GCM, Auth: AuthSHA256}
				if err := cfg.Prepare(); err != nil {
					t.Fatal(err)
				}
				servers := make(chan *memoryPacketIO, 2)
				open := func(context.Context) (PacketIO, error) {
					local, remote := newMemoryPacketPair()
					servers <- remote
					readCtx, stop := context.WithCancel(ctx)
					return &controlIOPacketAdapter{io: local, ctx: readCtx, cancel: stop}, nil
				}
				done := make(chan error, 1)
				go func() {
					client, _, err := DialWithCredentials(ctx, cfg, "test",
						func(context.Context, ChallengeRequest) (string, error) { return "fixture", nil },
						func(context.Context) (string, string, error) { return "sample", "fixture", nil }, open)
					if client != nil {
						_ = client.Close()
					}
					done <- err
				}()
				server := testLoginServer(t, ctx, <-servers, cert, "sample", "fixture")
				send := func(msg string) {
					t.Helper()
					if _, err := server.Write([]byte(msg + "\x00")); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "CRV1" {
					send("AUTH_FAILED,CRV1:R:opaque:c2FtcGxl:Code")
					server = testLoginServer(t, ctx, <-servers, cert, "sample", "CRV1::opaque::fixture")
				} else {
					send("AUTH_PENDING,timeout 30\x00INFO_PRE,CR_TEXT:R:Code")
					expectControlText(t, server, "CR_RESPONSE,"+base64.StdEncoding.EncodeToString([]byte("fixture")))
					if mode == "shortened" {
						send("AUTH_PENDING,timeout 2")
						select {
						case err := <-done:
							if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, os.ErrDeadlineExceeded) {
								t.Fatalf("expected expiry: %v", err)
							}
						case <-time.After(3 * time.Second):
							t.Fatal("shorter server limit ignored")
						}
						return
					}
					send("AUTH_PENDING,timeout 90")
				}
				time.Sleep(45 * time.Second)
				send("PUSH_REPLY,ifconfig 10.8.0.6 10.8.0.5,cipher AES-128-GCM")
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}
