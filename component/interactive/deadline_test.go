//go:build go1.25

package interactive

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestInteractiveDeadlines(t *testing.T) {
	// The go 1.20 module defaults to legacy timers, unsupported by synctest.
	t.Setenv("GODEBUG", "asynctimerchan=0")
	for _, tc := range []struct {
		name, kind        string
		hard, input, wait time.Duration
		want              string
	}{
		{"late OTP", "text", 300 * time.Second, 135 * time.Second, 29 * time.Second, ""},
		{"last moment", "credentials", 300 * time.Second, 120*time.Second - 100*time.Millisecond, 29 * time.Second, ""},
		{"input expired", "credentials", 300 * time.Second, 121 * time.Second, 0, "input"},
		{"delayed OTP", "text", 300 * time.Second, time.Second, 45 * time.Second, ""},
		{"slow confirmation", "text", 300 * time.Second, time.Second, 120 * time.Second, ""},
		{"no reply", "text", 300 * time.Second, time.Second, 301 * time.Second, "deadline"},
		{"server limit", "text", 20 * time.Second, 18 * time.Second, 3 * time.Second, "deadline"},
		{"overall", "text", 300 * time.Second, 301 * time.Second, 0, "deadline"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := &Broker{events: make(chan Challenge, 4)}
				parent, cancel := context.WithCancel(context.Background())
				defer cancel()
				ctx, stop := context.WithTimeout(parent, tc.hard)
				defer stop()
				s, err := b.Open(ctx, Challenge{Kind: tc.kind}, cancel)
				if err != nil {
					t.Fatal(err)
				}
				id := (<-b.events).ID
				time.Sleep(tc.input)
				synctest.Wait()
				answer := Response{Response: "fixture"}
				if tc.kind == "credentials" {
					answer.Username = "user"
				}
				if !b.respond(id, answer) {
					if _, err := s.WaitResponse(ctx); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatal("expected expired input")
					}
				} else {
					// Delay the consumer across the old input deadline, not just Finish.
					time.Sleep(tc.wait)
					synctest.Wait()
					if b.respond(id, answer) {
						t.Fatal("duplicate accepted")
					}
					if tc.want == "" {
						if got, err := s.WaitResponse(ctx); err != nil || got != answer {
							t.Fatal("lost accepted response")
						}
					} else if parent.Err() == nil {
						t.Fatal("response timeout did not interrupt handshake")
					}
					s.Finish(nil)
				}
				event := <-b.events
				if event.Reason != tc.want || (event.State == "approved") != (tc.want == "") || len(b.snapshot()) != 0 {
					t.Fatalf("unexpected result %s/%s", event.State, event.Reason)
				}
			})
		})
	}
}

func TestNextStageRetiresResponseTimer(t *testing.T) {
	t.Setenv("GODEBUG", "asynctimerchan=0")
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		b := &Broker{events: make(chan Challenge, 4)}
		s, err := b.Open(ctx, Challenge{Kind: "credentials"}, cancel)
		if err != nil {
			t.Fatal(err)
		}
		if !b.respond(s.info.ID, Response{Username: "user", Response: "fixture"}) {
			t.Fatal("submit failed")
		}
		if _, err = s.WaitResponse(ctx); err != nil {
			t.Fatal(err)
		}
		time.Sleep(45 * time.Second)
		otp, err := s.Next(ctx, Challenge{Kind: "text", InputDeadline: time.Now().Add(140 * time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(135 * time.Second)
		synctest.Wait()
		if ctx.Err() != nil || !b.respond(otp.info.ID, Response{Response: "fixture"}) {
			t.Fatal("old timer interrupted OTP")
		}
		time.Sleep(45 * time.Second)
		synctest.Wait()
		if ctx.Err() != nil {
			t.Fatal("retired OTP input deadline interrupted confirmation")
		}
		otp.Finish(nil)
	})
}
