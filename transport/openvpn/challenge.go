package openvpn

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	ErrChallengeUnavailable = errors.New("openvpn interactive verification unavailable")
	ErrChallengeCanceled    = errors.New("openvpn verification canceled")
	errInvalidChallenge     = errors.New("openvpn invalid authentication challenge")
	errChallengeInterrupted = errors.New("openvpn verification interrupted")
)

// IsAuthenticationRejected excludes transport interruptions after a challenge.
func IsAuthenticationRejected(err error) bool { return errors.Is(err, errAuthFailed) }

// IsAuthenticationError distinguishes an unsuccessful login from a dial error.
func IsAuthenticationError(err error) bool {
	return errors.Is(err, errAuthFailed) || errors.Is(err, ErrChallengeCanceled) ||
		errors.Is(err, ErrChallengeUnavailable) || errors.Is(err, errInvalidChallenge) ||
		errors.Is(err, errChallengeInterrupted)
}

// ChallengeHandler runs only after TLS verification. It must honor cancellation
// and must never log an answer, the server's challenge state or its raw prompt.
type ChallengeHandler func(context.Context, ChallengeRequest) (string, error)
type CredentialsHandler func(context.Context) (username, password string, err error)

func (c *ClientConfig) UsesUserPass() bool {
	return len(bytes.TrimSpace(c.Cert)) == 0 || strings.TrimSpace(c.Username) != ""
}

func (c *ClientConfig) NeedsCredentials() bool {
	return c.UsesUserPass() && c.Password == ""
}

type ChallengeRequest struct {
	Method               string
	Node, Server, Prompt string
}

type dynamicChallenge struct {
	state, username, prompt string
}

func (*dynamicChallenge) Error() string { return "openvpn dynamic verification required" }
func (*dynamicChallenge) Unwrap() error { return errAuthFailed }

func hasMethod(list, value string) bool {
	for _, item := range strings.Split(list, ",") {
		if item == value {
			return true
		}
	}
	return false
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func parseDynamicChallenge(payload string) error {
	// The final prompt can contain colons. The state is opaque and bound
	// to this challenge; it is never part of a loggable error string.
	fields := strings.SplitN(payload, ":", 4)
	if len(fields) != 4 || fields[1] == "" || len(fields[1]) > 4096 ||
		strings.ContainsAny(fields[1], "\x00\r\n") {
		return errInvalidChallenge
	}
	if !hasMethod(fields[0], "R") {
		return errAuthFailed
	}
	user, err := base64.StdEncoding.DecodeString(fields[2])
	if err != nil || len(user) == 0 || len(user) > 1024 || bytes.ContainsAny(user, "\x00\r\n") {
		return errInvalidChallenge
	}
	return &dynamicChallenge{state: fields[1], username: string(user), prompt: fields[3]}
}

// One exchange belongs to a single initial login, including a CRV1 reconnect.
type challengeExchange struct {
	handler      ChallengeHandler
	credentials  CredentialsHandler
	user, pass   string
	node, server string
	answered     bool
}

func (x *challengeExchange) ask(ctx context.Context, method, prompt string, until time.Time) (string, error) {
	if x == nil || x.handler == nil {
		return "", ErrChallengeUnavailable
	}
	if x.answered {
		return "", fmt.Errorf("%w: repeated request", errInvalidChallenge)
	}
	if len(prompt) > 4096 || !utf8.ValidString(prompt) {
		return "", errInvalidChallenge
	}
	x.answered = true
	if !until.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, until)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	answer, err := x.handler(ctx, ChallengeRequest{Method: method, Node: x.node, Server: x.server, Prompt: prompt})
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		return "", err
	}
	if len(answer) == 0 || len(answer) > 512 || strings.ContainsAny(answer, "\x00\r\n") {
		return "", fmt.Errorf("%w: invalid response", errInvalidChallenge)
	}
	return answer, nil
}

func interactivePeerInfo(peer map[string]string) map[string]string {
	methods := peer["IV_SSO"]
	if hasMethod(methods, "crtext") {
		return peer
	}
	out := make(map[string]string, len(peer)+1)
	for k, v := range peer {
		out[k] = v
	}
	out["IV_SSO"] = strings.TrimPrefix(methods+",crtext", ",")
	return out
}

// Dial authenticates a new tunnel. A CRV1 answer is valid for one fresh
// TLS connection only; CR_TEXT is answered on the existing control channel.
func Dial(ctx context.Context, cfg *ClientConfig, node string, handler ChallengeHandler,
	open func(context.Context) (PacketIO, error)) (_ *Client, _ *PushReply, err error) {
	return DialWithCredentials(ctx, cfg, node, handler, nil, open)
}

func DialWithCredentials(ctx context.Context, cfg *ClientConfig, node string, handler ChallengeHandler, credentials CredentialsHandler, open func(context.Context) (PacketIO, error)) (_ *Client, _ *PushReply, err error) {
	if cfg == nil || open == nil {
		return nil, nil, errors.New("missing openvpn config or transport")
	}
	exchange := &challengeExchange{handler: handler, credentials: credentials, node: node, server: cfg.RemoteAddress()}
	defer func() {
		exchange.user, exchange.pass = "", ""
		exchange.credentials = nil
		// Even a transport failure after a challenge must suppress queued
		// logins. The server may already have delivered an SMS.
		if !exchange.answered || err == nil {
			return
		}
		if errors.Is(err, errAuthFailed) {
			// The rejection reason may contain the submitted response.
			err = errAuthFailed
		} else if !IsAuthenticationError(err) {
			err = fmt.Errorf("%w: %w", errChallengeInterrupted, err)
		}
	}()
	var retry *dynamicChallenge
	var answer string
	for {
		io, err := open(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("connect OpenVPN server: %w", err)
		}
		client, err := NewClient(cfg, io)
		if err != nil {
			_ = io.Close()
			return nil, nil, err
		}
		client.challenge = exchange
		if retry != nil {
			client.authUser = retry.username
			client.authPass = "CRV1::" + retry.state + "::" + answer
			answer = ""
		}
		push, err := client.Handshake(ctx)
		if err == nil {
			return client, push, nil
		}
		_ = client.Close()
		if !errors.As(err, &retry) {
			return nil, nil, fmt.Errorf("make OpenVPN handshake: %w", err)
		}
		answer, err = exchange.ask(ctx, "CRV1", retry.prompt, client.authPendingDeadline())
		if err != nil {
			return nil, nil, err
		}
	}
}

func (c *Client) handleTextChallenge(ctx context.Context, buf []byte) (bool, error) {
	if !bytes.Contains(buf, []byte("CR_TEXT:")) {
		return false, nil
	}
	msgs, _ := splitControlMessages(buf)
	for _, msg := range msgs {
		payload, ok := strings.CutPrefix(string(msg), "INFO_PRE,CR_TEXT:")
		if !ok {
			payload, ok = strings.CutPrefix(string(msg), "INFO,CR_TEXT:")
		}
		if !ok {
			continue
		}
		flags, prompt, ok := strings.Cut(payload, ":")
		if !ok {
			return false, errInvalidChallenge
		}
		if !hasMethod(flags, "R") {
			continue
		}
		answer, err := c.challenge.ask(ctx, "CR_TEXT", prompt, c.authPendingDeadline())
		if err != nil {
			return false, err
		}
		const prefix = "CR_RESPONSE,"
		wire := make([]byte, len(prefix)+base64.StdEncoding.EncodedLen(len(answer))+1)
		copy(wire, prefix)
		base64.StdEncoding.Encode(wire[len(prefix):], []byte(answer))
		_, err = c.tlsConn.Load().Write(wire)
		wipeBytes(wire)
		if err != nil {
			return false, fmt.Errorf("write openvpn challenge response: %w", err)
		}
		return true, nil
	}
	return false, nil
}
