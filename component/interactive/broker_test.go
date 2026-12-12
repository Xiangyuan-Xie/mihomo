package interactive

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLifecycle(t *testing.T) {
	b := new(Broker)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c := Challenge{Node: "test", Method: "CR_TEXT"}
	if _, err := b.Open(ctx, c, cancel); !errors.Is(err, ErrUnavailable) {
		t.Fatal("no owner")
	}
	b.events = make(chan Challenge, 8)
	s, err := b.Open(ctx, c, cancel)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.Open(ctx, c, cancel); err == nil {
		t.Fatal("duplicate login")
	}
	path := "/auth/challenges/" + s.info.ID
	handler := b.handler("session")
	req := func(method, path, key, body string, status int) {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status || strings.Contains(w.Body.String(), "synthetic-answer") {
			t.Fatalf("unexpected status or disclosure: %d", w.Code)
		}
	}
	req("GET", "/auth/challenges", "wrong", "", 401)
	req("GET", "/auth/challenges", "session", "", 200)
	req("DELETE", path, "wrong", "", 401)
	req("POST", path+"/response", "session", "{}", 400)
	body := "{\"response\":\"synthetic-answer\"}"
	req("POST", path+"/response", "session", body, 204)
	req("POST", path+"/response", "session", body, 409)
	req("GET", "/auth/challenges", "session", "", 200)
	if a, err := s.Wait(ctx); err != nil || a != "synthetic-answer" {
		t.Fatal("lost response")
	}
	s.Finish(nil)
	if len(b.snapshot()) != 0 || (<-b.events).State != "pending" || (<-b.events).State != "approved" {
		t.Fatal("wrong transition")
	}
	s, err = b.Open(ctx, c, cancel)
	if err != nil {
		t.Fatal(err)
	}
	req(http.MethodDelete, "/auth/challenges/"+s.info.ID, "session", "", 204)
	if _, err := s.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("cancel ignored")
	}
}
func TestOwnerDisconnectAndExpiry(t *testing.T) {
	b := new(Broker)
	owner, disconnect := context.WithCancel(context.Background())
	defer disconnect()
	done := make(chan struct{})
	go func() { defer close(done); b.stream(httptest.NewRecorder(), owner) }()
	until := time.Now().Add(time.Second)
	for !b.Ready() {
		if time.Now().After(until) {
			t.Fatal("stream not ready")
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	s, err := b.Open(ctx, Challenge{Node: "timeout"}, cancel)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expected timeout")
	}
	if b.resolve(s.info.ID, "late") {
		t.Fatal("accepted late answer")
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	s, err = b.Open(ctx2, Challenge{Node: "disconnected"}, cancel2)
	if err != nil {
		t.Fatal(err)
	}
	disconnect()
	<-done
	if b.Ready() || ctx2.Err() == nil || b.resolve(s.info.ID, "late") {
		t.Fatal("stale session")
	}
}
