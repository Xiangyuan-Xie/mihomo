package interactive

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

type Login interface {
	Logout()
	PrepareTest(context.Context) error
	NeedsInteraction() bool
	Name() string
}

// Selected resolves live selector paths without touching provider health checks.
// Only the immediate group containing the requested leaf authorizes its click.
type Selection struct {
	Login    Login
	Provider string
}

var Selected func() map[string]Selection

type probe struct {
	cancel context.CancelFunc
	done   chan struct{}
	result string
}

func (b *Broker) prepareTest(w http.ResponseWriter, r *http.Request) {
	var cmd struct{ Group, Node, Provider string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&cmd) != nil || cmd.Group == "" || cmd.Node == "" {
		w.WriteHeader(400)
		return
	}
	result := b.prepare(r.Context(), cmd.Group, cmd.Node, cmd.Provider)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"result": result})
}

func (b *Broker) prepare(ctx context.Context, group, node, provider string) string {
	b.testsMu.Lock()
	if ctx.Err() != nil {
		b.testsMu.Unlock()
		return "cancelled"
	}
	if !b.Ready() || Selected == nil {
		b.testsMu.Unlock()
		return "skipped"
	}
	target := Selected()[group]
	login := target.Login
	if login == nil || login.Name() != node || provider != target.Provider {
		b.testsMu.Unlock()
		return "skipped"
	}
	if b.tests == nil {
		b.tests = make(map[Login]*probe)
	}
	if old := b.tests[login]; old != nil {
		select {
		case <-old.done: // Recheck the live tunnel after a natural disconnect.
		default:
			b.testsMu.Unlock()
			select {
			case <-ctx.Done():
				return "cancelled"
			case <-old.done:
				return old.result
			}
		}
	}
	run, cancel := context.WithTimeout(ctx, 300*time.Second)
	p := &probe{cancel: cancel, done: make(chan struct{})}
	b.tests[login] = p
	b.testsMu.Unlock()
	defer cancel()
	err := login.PrepareTest(run)
	b.testsMu.Lock()
	defer b.testsMu.Unlock()
	defer close(p.done)
	switch {
	case b.tests[login] != p || errors.Is(run.Err(), context.Canceled) || errors.Is(err, context.Canceled):
		p.result = "cancelled"
	case err != nil || run.Err() != nil:
		p.result = "failed"
	default:
		p.result = "ready"
	}
	if b.tests[login] == p && (p.result != "ready" || !login.NeedsInteraction()) {
		delete(b.tests, login)
	}
	return p.result
}

// SelectionChanged is called after releasing selector/provider locks.
func (b *Broker) SelectionChanged() { b.release(false) }
func (b *Broker) ResetTests()       { b.release(true) }
func (b *Broker) release(all bool) {
	b.testsMu.Lock()
	defer b.testsMu.Unlock()
	if len(b.tests) == 0 {
		return
	}
	live := make(map[Login]bool)
	if !all && Selected != nil {
		for _, s := range Selected() {
			live[s.Login] = true
		}
	}
	for login, p := range b.tests {
		if live[login] {
			continue
		}
		delete(b.tests, login)
		p.cancel()
		if login.NeedsInteraction() {
			login.Logout()
		}
	}
}
