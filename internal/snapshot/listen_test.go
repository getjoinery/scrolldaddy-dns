package snapshot

import "net"

func netListen6() (net.Listener, error) {
	return net.Listen("tcp6", "[::1]:0")
}
