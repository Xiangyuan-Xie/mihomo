package interactive

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// Serve accepts exactly one bootstrap key on the parent's stdin pipe. EOF
// means owner loss, even if another process keeps an HTTP request alive.
func (b *Broker) Serve(owner io.Reader) (func(), error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(owner, raw); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	l, cleanup, err := listen("mihomo-auth-" + hex.EncodeToString(sum[:16]))
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: b.handler(hex.EncodeToString(raw)), ReadTimeout: 5 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 4096}
	go func() { _ = srv.Serve(l); cleanup() }()
	stop := func() { _ = srv.Close(); b.Cancel("") }
	go func() { _, _ = io.Copy(io.Discard, owner); stop() }()
	return stop, nil
}

// Deliberately not registered on the shared external controller.
func (b *Broker) handler(key string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+key)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		path := r.URL.Path
		const prefix = "/auth/challenges/"
		switch {
		case path == "/auth/prepare-test" && r.Method == "POST":
			b.prepareTest(w, r)
			return
		case path == "/auth/sessions":
			b.sessions(w, r)
			return
		case r.Method == "GET" && path == "/auth/events":
			b.stream(w, r.Context(), r.Header.Get("X-Interactive-Auth") == "2")
			return
		case r.Method == "GET" && path == "/auth/capabilities":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"version":2,"manualTest":true,"kinds":["credentials","text","select","confirm","browser"]}`)
			return
		case r.Method == "GET" && path == "/auth/challenges":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(b.snapshot())
			return
		case strings.HasPrefix(path, prefix):
			id := strings.TrimPrefix(path, prefix)
			var answer Response
			if r.Method == "POST" && strings.HasSuffix(id, "/response") {
				id = strings.TrimSuffix(id, "/response")
				var v Response
				data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
				if err != nil || json.Unmarshal(data, &v) != nil || len(v.Response) == 0 || len(v.Response) > 512 || strings.ContainsAny(v.Response, "\r\n\x00") {
					w.WriteHeader(400)
					return
				}
				answer = v
			} else if r.Method != "DELETE" {
				w.WriteHeader(405)
				return
			}
			if !b.respond(id, answer) {
				w.WriteHeader(http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(404)
	})
}

func (b *Broker) stream(w http.ResponseWriter, ctx context.Context, v2 ...bool) {
	b.mu.Lock()
	if b.events != nil {
		b.mu.Unlock()
		w.WriteHeader(409)
		return
	}
	events := make(chan Challenge, 128)
	b.events = events
	b.v2 = len(v2) > 0 && v2[0]
	b.mu.Unlock()
	defer func() { b.mu.Lock(); b.cancelLocked(""); b.events = nil; b.mu.Unlock(); b.release(true) }()
	w.Header().Set("Content-Type", "application/x-ndjson")
	out := json.NewEncoder(w)
	ctrl := http.NewResponseController(w)
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	var event Challenge
	for {
		if err := ctrl.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return
		}
		if out.Encode(event) != nil || ctrl.Flush() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case event = <-events:
		case <-ticker.C:
			event = Challenge{}
		}
	}
}
