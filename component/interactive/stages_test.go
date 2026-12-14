package interactive

import (
	"context"
	"testing"
	"time"
)

func TestStages(t *testing.T) {
	b := &Broker{events: make(chan Challenge, 8)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := Challenge{Node: "test", Kind: "credentials"}
	s, err := b.Open(ctx, c, cancel)
	if err != nil {
		t.Fatal(err)
	}
	if b.respond(s.info.ID, Response{Response: "text"}) || !b.respond(s.info.ID, Response{Username: "sample", Response: "fixture"}) {
		t.Fatal("untyped reply")
	}
	a, err := s.WaitResponse(ctx)
	if err != nil || a.Username != "sample" || a.Response != "fixture" {
		t.Fatal("wrong credentials")
	}
	s.deadline = time.Now().Add(time.Minute)
	c.Kind = "select"
	c.Choices = []string{"email", "sms"}
	next, err := s.Next(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if s.info.SessionID != next.info.SessionID || next.info.ID == s.info.ID || next.info.Expires != s.deadline.UnixMilli() || len(b.snapshot()) != 1 {
		t.Fatal("stage lifecycle")
	}
	if b.respond(s.info.ID, Response{Response: ""}) || b.respond(next.info.ID, Response{Response: "other"}) || !b.respond(next.info.ID, Response{Response: "email"}) || b.respond(next.info.ID, Response{Response: "sms"}) {
		t.Fatal("stale or invalid reply")
	}
	s.Finish(nil)
	if !b.respond(next.info.ID, Response{Response: ""}) || ctx.Err() == nil || len(b.snapshot()) != 0 {
		t.Fatal("cancel after submit")
	}
}
