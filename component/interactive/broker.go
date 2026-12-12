// Package interactive coordinates one-shot authentication with a local UI.
// Protocol state belongs to the adapter and is never included in an event.
package interactive

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

var Default = new(Broker)
var ErrUnavailable = errors.New("interactive client unavailable")

type Challenge struct {
	ID       string `json:"id"`
	Protocol string `json:"protocol"`
	Method   string `json:"method"`
	Node     string `json:"node"`
	Server   string `json:"server"`
	Prompt   string `json:"prompt"`
	Expires  int64  `json:"expires"`
	State    string `json:"state"`
}

type Session struct {
	b      *Broker
	info   Challenge
	answer chan string
	cancel context.CancelFunc
}

type Broker struct {
	mu     sync.Mutex
	active map[string]*Session
	events chan Challenge
}

func (b *Broker) Ready() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.events != nil
}

// Open registers a request only after a verified challenge has arrived.
func (b *Broker) Open(ctx context.Context, c Challenge, cancel context.CancelFunc) (*Session, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.events == nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	for _, s := range b.active {
		if s.info.Node == c.Node && s.info.Protocol == c.Protocol {
			return nil, ErrUnavailable
		}
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	until := time.Now().Add(120 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(until) {
		until = d
	}
	c.ID, c.Expires, c.State = hex.EncodeToString(id[:]), until.UnixMilli(), "pending"
	s := &Session{b: b, info: c, answer: make(chan string, 1), cancel: cancel}
	if b.active == nil {
		b.active = make(map[string]*Session)
	}
	select {
	case b.events <- c:
		b.active[c.ID] = s
	default:
		return nil, ErrUnavailable
	}
	return s, nil
}

func (s *Session) Wait(ctx context.Context) (string, error) {
	t := time.NewTimer(time.Until(time.UnixMilli(s.info.Expires)))
	defer t.Stop()
	select {
	case <-ctx.Done():
		s.b.end(s, ctx.Err())
		return "", ctx.Err()
	case <-t.C:
		s.b.end(s, context.DeadlineExceeded)
		return "", context.DeadlineExceeded
	case a := <-s.answer:
		if a == "" {
			return "", context.Canceled
		}
		return a, ctx.Err()
	}
}

// Finish reports the actual protocol result, not just receipt of input.
func (s *Session) Finish(err error) { s.b.end(s, err) }
func (b *Broker) end(s *Session, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	state := "approved"
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		state = "expired"
	case errors.Is(err, context.Canceled):
		state = "cancelled"
	case err != nil:
		state = "rejected"
	}
	b.finishLocked(s, state)
}

func (b *Broker) finishLocked(s *Session, state string) {
	if b.active[s.info.ID] != s {
		return
	}
	delete(b.active, s.info.ID)
	if s.info.State == "pending" {
		s.answer <- ""
	}
	s.info.State = state
	select {
	case b.events <- s.info:
	default:
	}
}

func (b *Broker) resolve(id, answer string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.active[id]
	if s == nil || s.info.State != "pending" || time.Now().UnixMilli() >= s.info.Expires {
		return false
	}
	if answer == "" {
		b.finishLocked(s, "cancelled")
		s.cancel()
	} else {
		s.info.State = "submitted"
		s.answer <- answer
	}
	return true
}

func (b *Broker) snapshot() []Challenge {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Challenge, 0, len(b.active))
	for _, s := range b.active {
		out = append(out, s.info)
	}
	return out
}

func (b *Broker) cancelLocked(node string) {
	for _, s := range b.active {
		if node == "" || s.info.Node == node {
			b.finishLocked(s, "cancelled")
			s.cancel()
		}
	}
}

// Cancel invalidates affected logins on provider replacement or config reload.
func (b *Broker) Cancel(node string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cancelLocked(node)
}
