package interactive

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
)

type testLogin struct {
	err           error
	starts, stops int
	start         chan struct{}
}

func (n *testLogin) Name() string           { return "vpn" }
func (n *testLogin) Logout()                { n.stops++ }
func (n *testLogin) NeedsInteraction() bool { return true }
func (n *testLogin) PrepareTest(ctx context.Context) error {
	n.starts++
	if n.start != nil {
		close(n.start)
		<-ctx.Done()
		return ctx.Err()
	}
	return n.err
}

func TestPreparationFailureResponse(t *testing.T) {
	prev := Selected
	defer func() { Selected = prev }()
	b := &Broker{events: make(chan Challenge, 2)}
	n := &testLogin{}
	Selected = func() map[string]Selection { return map[string]Selection{"A": {Login: n}} }
	for _, tc := range []struct {
		err  error
		want preparation
	}{
		{ErrAuthentication, preparation{Result: "failed", Reason: "authentication"}},
		{errors.Join(ErrDialog, context.DeadlineExceeded), preparation{Result: "failed", Reason: "deadline", Dialog: true}},
		{errors.New("sensitive transport detail"), preparation{Result: "failed", Reason: "connection"}},
		{errors.Join(ErrTunnel, context.DeadlineExceeded), preparation{Result: "failed", Reason: "tunnel"}},
		{context.Canceled, preparation{Result: "cancelled"}},
		{nil, preparation{Result: "ready"}},
	} {
		n.err = tc.err
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/auth/prepare-test", strings.NewReader(`{"node":"vpn","group":"A"}`))
		b.prepareTest(w, r)
		want, _ := json.Marshal(tc.want)
		if strings.TrimSpace(w.Body.String()) != string(want) {
			t.Fatalf("unexpected response for %s", tc.want.Reason)
		}
	}
}
func TestManualProbe(t *testing.T) {
	prev := Selected
	defer func() { Selected = prev }()
	b := &Broker{events: make(chan Challenge, 4)}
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
	if b.prepare(ctx, "X", "vpn", "src").Result != "skipped" || b.prepare(ctx, "A", "vpn", "other").Result != "skipped" || n.starts != 0 {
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
	go func() { done <- b.prepare(ctx, "A", "vpn", "src").Result }()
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
	go func() { second <- b.prepare(ctx, "A", "vpn", "src").Result }()
	<-entered
	b.testsMu.Lock()
	delete(paths, "A")
	b.testsMu.Unlock()

	b.SelectionChanged()
	if <-done != "cancelled" || <-second != "cancelled" || n.starts != 2 || n.stops != 2 {
		t.Fatal("switch did not cancel login")
	}
}
