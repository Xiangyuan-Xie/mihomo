package executor

import (
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/component/interactive"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
)

func loginAdapter(p C.Proxy) interactive.Login {
	adapter := p.Adapter()
	if wrapped, ok := adapter.(interface{ InnerAdapter() C.ProxyAdapter }); ok {
		adapter = wrapped.InnerAdapter()
	}
	login, _ := adapter.(interactive.Login)
	return login
}

// A nested selector is not an independent root unless rules also target it.
// GLOBAL is synthetic and must not retain a VPN while running in rule mode.
func selectedLogins(proxies map[string]C.Proxy, rules []C.Rule, mode tunnel.TunnelMode) map[string]interactive.Selection {
	out := map[string]interactive.Selection{}
	if mode == tunnel.Direct {
		return out
	}
	groups := map[string]outboundgroup.ProxyGroup{}
	children := map[string]bool{}
	for name, p := range proxies {
		if group, ok := p.Adapter().(outboundgroup.ProxyGroup); ok {
			groups[name] = group
			if name != "GLOBAL" {
				for _, child := range group.Proxies() {
					if _, ok := child.Adapter().(outboundgroup.ProxyGroup); ok {
						children[child.Name()] = true
					}
				}
			}
		}
	}
	for _, rule := range rules {
		delete(children, rule.Adapter())
	}
	seen := map[string]bool{}
	var visit func(string)
	visit = func(name string) {
		group := groups[name]
		if seen[name] || group == nil || group.Type() == C.LoadBalance {
			return
		}
		seen[name] = true
		child := group.Unwrap(&C.Metadata{}, false)
		if child == nil {
			return
		}
		if login := loginAdapter(child); login != nil {
			out[name] = interactive.Selection{Login: login, Provider: child.ProxyInfo().ProviderName}
		} else if _, ok := child.Adapter().(outboundgroup.ProxyGroup); ok {
			visit(child.Name())
		}
	}
	if mode == tunnel.Global {
		visit("GLOBAL")
	} else {
		for name := range groups {
			if name != "GLOBAL" && !children[name] {
				visit(name)
			}
		}
	}
	return out
}

func init() {
	interactive.Selected = func() map[string]interactive.Selection {
		proxies, rules := tunnel.SelectionSnapshot()
		return selectedLogins(proxies, rules, tunnel.Mode())
	}
	interactive.Lookup = func() map[string]interactive.Login {
		result := map[string]interactive.Login{}
		seen := map[string]interactive.Login{}
		add := func(p C.Proxy) {
			if login := loginAdapter(p); login != nil {
				// Do not send commands to ambiguous provider entries.
				if old, exists := seen[p.Name()]; exists && old != login {
					delete(result, p.Name())
					return
				}
				if _, exists := seen[p.Name()]; !exists {
					seen[p.Name()] = login
					result[p.Name()] = login
				}
			}
		}
		proxies, providers := tunnel.ProxySnapshot()
		for _, proxy := range proxies {
			add(proxy)
		}
		for _, provider := range providers {
			for _, proxy := range provider.Proxies() {
				add(proxy)
			}
		}
		return result
	}
}
