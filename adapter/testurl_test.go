package adapter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNodeTestURL(t *testing.T) {
	m := map[string]any{"name": "fixture", "type": "direct"}
	for _, invalid := range []any{true, "", "http://", "ftp://example.invalid:80", "https://name:pw@example.invalid", "https://example.invalid:70000", "https://example.invalid/#secret"} {
		m["test-url"] = invalid
		if _, err := ParseProxy(m); err == nil {
			t.Fatalf("accepted invalid address of type %T", invalid)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "HEAD" || r.URL.Path != "/campus" {
			t.Error("wrong probe")
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	m["test-url"] = srv.URL + "/campus"
	proxy, err := ParseProxy(m)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	fallback := "invalid"
	delay, err := proxy.URLTest(context.Background(), fallback, nil)
	if err != nil || delay == 0 || proxy.LastDelayForTestUrl(fallback) != delay || len(proxy.(*Proxy).DelayHistoryForTestUrl(srv.URL+"/campus")) != 1 || !proxy.AliveForTestUrl(fallback) {
		t.Fatalf("address/history mismatch: %v", err)
	}
	delete(m, "test-url")
	plain, err := ParseProxy(m)
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	if _, err = plain.URLTest(context.Background(), fallback, nil); err == nil {
		t.Fatal("fallback ignored")
	}
}
