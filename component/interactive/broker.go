// Package interactive coordinates one-shot authentication with a local UI.
// Protocol state belongs to the adapter and is never included in an event.
package interactive

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/exp/slices"
)

var Default = new(Broker)
var ErrUnavailable = errors.New("interactive client unavailable")

type Response struct {
	Username string `json:"username,omitempty"`
	Response string `json:"response"`
}

type Challenge struct {
	// An input-only deadline must not freeze a renewable protocol deadline.
	InputDeadline time.Time `json:"-"`
	SessionID     string    `json:"sessionId,omitempty"`
	Kind          string    `json:"kind,omitempty"`
	Username      string    `json:"username,omitempty"`
	Choices       []string  `json:"choices,omitempty"`
	URL           string    `json:"url,omitempty"`
	ID            string    `json:"id"`
	Protocol      string    `json:"protocol"`
	Method        string    `json:"method"`
	Node          string    `json:"node"`
	Server        string    `json:"server"`
	Prompt        string    `json:"prompt"`
	Expires       int64     `json:"expires"`
	State         string    `json:"state"`
	Reason        string    `json:"reason,omitempty"`
}

type Session struct {
	b        *Broker
	info     Challenge
	deadline time.Time
	timer    *time.Timer
	answer   chan Response
	cancel   context.CancelFunc
}

type Broker struct {
	mu      sync.Mutex
	active  map[string]*Session
	events  chan Challenge
	testsMu sync.Mutex
	tests   map[Login]*probe
}

func (b *Broker) Ready() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.events != nil
}

// Open registers a request only after a verified challenge has arrived.
func (b *Broker) Open(ctx context.Context, c Challenge, cancel context.CancelFunc) (*Session, error) {
	return b.open(ctx, c, cancel, nil)
}

// Next atomically retires the previous request without closing the dialog.
func (s *Session) Next(ctx context.Context, c Challenge) (*Session, error) {
	return s.b.open(ctx, c, s.cancel, s)
}

func (b *Broker) open(ctx context.Context, c Challenge, cancel context.CancelFunc, prev *Session) (*Session, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.events == nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	switch c.Kind {
	case "text", "credentials", "select", "confirm", "browser":
	default:
		return nil, ErrUnavailable
	}
	deadline := time.Now().Add(300 * time.Second)
	if prev != nil {
		if prev.expireResponseLocked() {
			return nil, context.DeadlineExceeded
		}
		if b.active[prev.info.ID] != prev || prev.info.State != "submitted" || c.Node != prev.info.Node || c.Protocol != prev.info.Protocol || c.Server != prev.info.Server {
			return nil, ErrUnavailable
		}
		deadline = prev.deadline
		c.SessionID = prev.info.SessionID
	} else {
		var sid [16]byte
		if _, err := rand.Read(sid[:]); err != nil {
			return nil, err
		}
		c.SessionID = hex.EncodeToString(sid[:])
	}
	for _, s := range b.active {
		if s == prev {
			continue
		}
		if s.info.Node == c.Node && s.info.Protocol == c.Protocol {
			return nil, ErrUnavailable
		}
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	// The caller supplies only hard deadlines (handshake and server).
	// A local input budget must never shorten the response window.
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	until := deadline
	if !c.InputDeadline.IsZero() && c.InputDeadline.Before(until) {
		until = c.InputDeadline
	}
	if input := time.Now().Add(120 * time.Second); c.Kind != "text" && input.Before(until) {
		until = input
	}
	if !until.After(time.Now()) {
		return nil, context.DeadlineExceeded
	}
	c.Reason = ""
	c.ID, c.Expires, c.State = hex.EncodeToString(id[:]), until.UnixMilli(), "pending"
	s := &Session{b: b, info: c, answer: make(chan Response, 1), deadline: deadline, cancel: cancel}
	if b.active == nil {
		b.active = make(map[string]*Session)
	}
	select {
	case b.events <- c:
		if prev != nil {
			prev.timer.Stop()
			delete(b.active, prev.info.ID)
		}
		b.active[c.ID] = s
		s.timer = time.AfterFunc(time.Until(until), func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			// Stop may race an already scheduled callback. Only a pending
			// request can expire on the input clock.
			if b.active[c.ID] == s && s.info.State == "pending" {
				b.finishLocked(s, "expired")
			}
		})
	default:
		return nil, ErrUnavailable
	}
	return s, nil
}

func (s *Session) WaitResponse(ctx context.Context) (Response, error) {
	select {
	case <-ctx.Done():
		s.b.end(s, ctx.Err())
		return Response{}, ctx.Err()
	case a := <-s.answer:
		if a.Response == "" {
			if s.info.State == "expired" {
				return Response{}, context.DeadlineExceeded
			}
			return Response{}, context.Canceled
		}
		return a, ctx.Err()
	}
}

// expireResponseLocked checks the clock as well as the timer: a delayed
// callback must not let an expired response start another stage.
func (s *Session) expireResponseLocked() bool {
	if s.b.active[s.info.ID] != s || s.info.State != "submitted" || time.Now().Before(s.deadline) {
		return false
	}
	s.b.finishLocked(s, "expired")
	s.cancel()
	return true
}

func isDeadline(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded)
}

// Finish reports the actual protocol result, not just receipt of input.
func (s *Session) Finish(err error) error {
	return s.b.end(s, err)
}

func (b *Broker) end(s *Session, err error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.active[s.info.ID] == s && !s.expireResponseLocked() {
		state := "approved"
		switch {
		case isDeadline(err):
			state = "expired"
		case errors.Is(err, context.Canceled):
			state = "cancelled"
		case err != nil:
			state = "rejected"
			s.info.Reason = failedPreparation(err).Reason
		}
		b.finishLocked(s, state)
	}
	// A cancellation/expiry may already have ended this request while
	// the transport was returning its result.
	switch s.info.State {
	case "expired":
		return context.DeadlineExceeded
	case "cancelled":
		return context.Canceled
	}
	return err
}

func (b *Broker) finishLocked(s *Session, state string) {
	if b.active[s.info.ID] != s {
		return
	}
	delete(b.active, s.info.ID)
	s.timer.Stop()
	pending := s.info.State == "pending"
	if state == "expired" && s.info.Reason == "" {
		s.info.Reason = "deadline"
		if pending && s.info.Expires < s.deadline.UnixMilli() && (s.info.InputDeadline.IsZero() || s.info.Expires < s.info.InputDeadline.UnixMilli()) {
			s.info.Reason = "input"
		}
	}
	s.info.State = state
	if pending {
		s.answer <- Response{}
	}
	select {
	case b.events <- s.info:
	default:
	}
}

func (b *Broker) respond(id string, answer Response) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.active[id]
	if s == nil {
		return false
	}
	if answer.Response == "" {
		b.finishLocked(s, "cancelled")
		s.cancel()
		return true
	}
	if s.info.State != "pending" || time.Now().UnixMilli() >= s.info.Expires {
		return false
	}
	if s.info.Kind == "credentials" {
		answer.Username = strings.TrimSpace(answer.Username)
		if answer.Username == "" || len(answer.Username) > 512 || strings.ContainsAny(answer.Username, "\x00\r\n") {
			return false
		}
	} else if answer.Username != "" {
		return false
	}
	switch s.info.Kind {
	case "select":
		if !slices.Contains(s.info.Choices, answer.Response) {
			return false
		}
	case "confirm", "browser":
		if answer.Response != "yes" {
			return false
		}
	}
	s.timer.Stop()
	s.info.State = "submitted"
	// Once submitted, only the overall deadline and the live transport can
	// time out the exchange. Do not restart the login budget at each step.
	s.timer = time.AfterFunc(time.Until(s.deadline), func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		s.expireResponseLocked()
	})
	s.answer <- answer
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
