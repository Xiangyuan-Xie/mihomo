package executor

import (
	"context"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
	"testing"
)

type testVPN struct{ *outbound.Base }

func (*testVPN) PrepareTest(context.Context) error { return nil }
func (*testVPN) NeedsInteraction() bool            { return true }
func (*testVPN) Logout()                           {}
func (*testVPN) LoginStatus() (string, string)     { return "openvpn", "idle" }

func TestNestedSelection(t *testing.T) {
	direct := adapter.NewProxy(outbound.NewDirect())
	vpn := adapter.NewProxy(&testVPN{Base: outbound.NewBase(outbound.BaseOption{Name: "vpn", Type: C.OpenVPN, ProviderName: "source"})})
	groups := map[string]C.Proxy{}
	makeGroup := func(name string, first C.Proxy) C.Proxy {
		members := []C.Proxy{first, direct}
		hc := provider.NewHealthCheck(members, "", 5000, 0, true, nil)
		pd, err := provider.NewCompatibleProvider(name, members, hc)
		if err != nil {
			t.Fatal(err)
		}
		s, err := outboundgroup.NewSelector(outboundgroup.GroupCommonOption{Name: name}, outboundgroup.SelectorOption{}, direct, []P.ProxyProvider{pd})
		if err != nil {
			t.Fatal(err)
		}
		groups[name] = adapter.NewProxy(s)
		return groups[name]
	}
	child := makeGroup("inner", vpn)
	parent := makeGroup("outer", child)
	makeGroup("GLOBAL", vpn)
	if s := selectedLogins(groups, nil, tunnel.Rule); len(s) != 1 || s["inner"].Provider != "source" {
		t.Fatal("missing nested selection")
	}
	if err := parent.Adapter().(*outboundgroup.Selector).Set("DIRECT"); err != nil {
		t.Fatal(err)
	}
	if len(selectedLogins(groups, nil, tunnel.Rule)) != 0 {
		t.Fatal("inactive child or GLOBAL retained a session")
	}
	if len(selectedLogins(groups, nil, tunnel.Global)) != 1 || len(selectedLogins(groups, nil, tunnel.Direct)) != 0 {
		t.Fatal("mode selection")
	}
}
