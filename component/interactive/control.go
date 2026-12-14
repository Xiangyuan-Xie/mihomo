package interactive

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
)

type Login interface {
	LoginStatus() (protocol, state string)
	Logout()
	PrepareTest(context.Context) error
	NeedsInteraction() bool
	Name() string
}

// Lookup is supplied at startup. Never retain a node after a config reload.
var Lookup func() map[string]Login

func (b *Broker) sessions(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	ready := b.events != nil && b.v2
	b.mu.Unlock()
	if Lookup == nil || !ready {
		w.WriteHeader(503)
		return
	}
	nodes := Lookup()
	switch r.Method {
	case "GET":
		type status struct {
			Node     string `json:"node"`
			Protocol string `json:"protocol"`
			State    string `json:"state"`
		}
		list := make([]status, 0, len(nodes))
		for name, node := range nodes {
			protocol, state := node.LoginStatus()
			list = append(list, status{name, protocol, state})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Node < list[j].Node })
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)
	case "POST":
		// Standalone login is no longer an entry point. Only a selected
		// node's private manual probe can initiate interactive authentication.
		var cmd struct{ Node, Action string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&cmd) != nil || cmd.Action != "logout" || nodes[cmd.Node] == nil {
			w.WriteHeader(400)
			return
		}
		nodes[cmd.Node].Logout()
		w.WriteHeader(204)
	default:
		w.WriteHeader(405)
	}
}
