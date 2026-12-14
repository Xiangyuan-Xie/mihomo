package interactive

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
)

type testLogin struct {
	starts, stops int
	start         chan struct{}
}

func (n *testLogin) Name() string                  { return "vpn" }
func (n *testLogin) LoginStatus() (string, string) { return "openvpn", "idle" }
func (n *testLogin) Logout()                       { n.stops++ }
func (n *testLogin) NeedsInteraction() bool        { return true }
func (n *testLogin) PrepareTest(ctx context.Context) error {
	n.starts++
	if n.start != nil {
		close(n.start)
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}
func TestManualProbe(t *testing.T) {
	prev := Selected
	defer func() { Selected = prev }()
	b := &Broker{events: make(chan Challenge, 4), v2: true}
	n := &testLogin{}
	group := Selection{Login: n, Provider: "src"}
	paths := map[string]Selection{"A": group, "B": group}
	Selected = func() map[string]Selection { return paths }
	call := func(key string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/auth/prepare-test", strings.NewReader(`{"node":"vpn","group":"A","provider":"src"}`))
		r.Header.Set("Authorization", "Bearer "+key)
		b.handler("secret").ServeHTTP(w, r)
		return w.Code
	}
	if call("bad") != 401 || n.starts != 0 {
		t.Fatal("untrusted probe")
	}
	ctx := context.Background()
	if b.prepare(ctx, "X", "vpn", "src") != "skipped" || b.prepare(ctx, "A", "vpn", "other") != "skipped" || n.starts != 0 {
		t.Fatal("selection bypass")
	}
	if call("secret") != 200 || n.starts != 1 {
		t.Fatal("selected test did not prepare")
	}
	delete(paths, "A")
	b.SelectionChanged()
	if n.stops != 0 {
		t.Fatal("other group still active")
	}
	delete(paths, "B")
	b.SelectionChanged()
	if n.stops != 1 {
		t.Fatal("last path did not release")
	}
	paths["A"] = group
	n.start = make(chan struct{})
	done := make(chan string, 1)
	go func() { done <- b.prepare(ctx, "A", "vpn", "src") }()
	<-n.start
	second := make(chan string, 1)
	entered := make(chan struct{})
	Selected = func() map[string]Selection {
		select {
		case <-entered:
		default:
			close(entered)
		}
		return paths
	}
	go func() { second <- b.prepare(ctx, "A", "vpn", "src") }()
	<-entered
	b.testsMu.Lock()
	delete(paths, "A")
	b.testsMu.Unlock()

	b.SelectionChanged()
	if <-done != "cancelled" || <-second != "cancelled" || n.starts != 2 || n.stops != 2 {
		t.Fatal("switch did not cancel login")
	}
}
