package interactive

import (
	"github.com/metacubex/wireguard-go/ipc/namedpipe"
	"golang.org/x/sys/windows"
	"net"
)

func listen(name string) (net.Listener, func(), error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(D;;GA;;;NU)(A;;GA;;;" + u.User.Sid.String() + ")")
	if err != nil {
		return nil, nil, err
	}
	cfg := namedpipe.ListenConfig{SecurityDescriptor: sd, InputBufferSize: 65536, OutputBufferSize: 65536}
	l, err := cfg.Listen("\\\\.\\pipe\\" + name)
	return l, func() {}, err
}
