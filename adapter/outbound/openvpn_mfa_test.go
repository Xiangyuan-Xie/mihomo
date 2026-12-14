package outbound

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/contextutils"
	C "github.com/metacubex/mihomo/constant"
	ovpn "github.com/metacubex/mihomo/transport/openvpn"
	"golang.org/x/sync/semaphore"
)

type canceledLoginDialer struct {
	C.Dialer
	calls atomic.Int32
}

func (d *canceledLoginDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.calls.Add(1)
	return nil, ovpn.ErrChallengeCanceled
}

func TestOpenVPNPassiveTraffic(t *testing.T) {
	d := &canceledLoginDialer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := &OpenVPN{Base: &Base{dialer: d}, config: &ovpn.ClientConfig{Proto: ovpn.ProtoTCP}, runLock: semaphore.NewWeighted(1), runCtx: ctx, option: &OpenVPNOption{}}
	for _, c := range []context.Context{ctx, contextutils.WithURLTest(ctx)} {
		if _, _, err := o.run(c); !errors.Is(err, contextutils.ErrTestRequiresLogin) {
			t.Fatal("unexpected passive result")
		}
	}
	if d.calls.Load() != 0 {
		t.Fatal("passive traffic opened a login")
	}
	if err := o.PrepareTest(ctx); err == nil || d.calls.Load() != 1 {
		t.Fatal("manual probe did not start")
	}
	o.config.Username, o.config.Password = "fixture", "fixture"
	o.interactiveRequired = true
	if _, _, err := o.run(ctx); !errors.Is(err, contextutils.ErrTestRequiresLogin) || d.calls.Load() != 1 {
		t.Fatal("known MFA requirement forgotten")
	}
}

func TestOpenVPNLoginCoalescing(t *testing.T) {
	d := &canceledLoginDialer{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	o := &OpenVPN{
		Base: &Base{dialer: d}, config: &ovpn.ClientConfig{Proto: ovpn.ProtoTCP, Username: "fixture", Password: "fixture"},
		runLock: semaphore.NewWeighted(1), runCtx: ctx, option: &OpenVPNOption{HandshakeTimeout: 1},
	}
	check := func() {
		t.Helper()
		if _, _, err := o.run(contextutils.WithURLTest(ctx)); !errors.Is(err, contextutils.ErrTestRequiresLogin) {
			t.Fatalf("health check was not skipped: %v", err)
		}
	}
	check()
	if !o.runLock.TryAcquire(1) {
		t.Fatal("idle health check retained login lock")
	}
	check()
	o.runLock.Release(1)
	if d.calls.Load() != 0 {
		t.Fatal("health check initiated a login")
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := o.run(ctx); err == nil || ctx.Err() != nil {
				t.Errorf("unexpected result: %v", err)
			}
		}()
	}
	wg.Wait()
	if d.calls.Load() != 1 {
		t.Fatalf("expected one login attempt, got %d", d.calls.Load())
	}
	o.retryAfter = time.Now().Add(-time.Second)
	if _, _, err := o.run(ctx); !errors.Is(err, ovpn.ErrChallengeCanceled) || d.calls.Load() != 2 {
		t.Fatal("login did not resume after cooldown")
	}
	o.Logout()
	if _, state := o.LoginStatus(); state != "logged-out" {
		t.Fatal("logout ignored")
	}
	o.retryAfter = time.Time{}
	if _, _, err := o.run(ctx); err == nil || d.calls.Load() != 2 {
		t.Fatal("traffic logged back in after logout")
	}
}
