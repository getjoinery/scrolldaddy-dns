// Command caddy is the Caddy the installer puts on a DNS server: the standard
// modules plus caddy-dns/cloudflare, so the certificate for the DoH name both
// servers answer is issued by a DNS challenge. go.mod pins Caddy and the
// module, and go.sum pins every dependency, so a build is checked module by
// module against the Go checksum database.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"

	_ "github.com/caddy-dns/cloudflare"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func main() {
	caddycmd.Main()
}
