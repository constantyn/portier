// Command portier runs the gateway: filtering proxy + owner UI.
package main

import (
	"flag"
	"log"
	"net/http"

	"github.com/constantyn/portier/internal/features/audit"
	"github.com/constantyn/portier/internal/features/policy"
	"github.com/constantyn/portier/internal/features/proxy"
	"github.com/constantyn/portier/internal/features/ui"
	"github.com/constantyn/portier/internal/shared/config"
	"github.com/constantyn/portier/internal/shared/identity"
	"tailscale.com/client/local"
)

func main() {
	cfgPath := flag.String("config", "dev/config.yaml", "config file")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	al, err := audit.Open(cfg.AuditDB)
	if err != nil {
		log.Fatal(err)
	}
	defer al.Close()

	var proxyID, uiID identity.Identity
	switch cfg.Identity {
	case "tailscale":
		// Both listeners ask the local tailscaled who is calling (design §4.4).
		ts := identity.Tailscale{Client: &local.Client{}}
		proxyID, uiID = ts, ts
		// TODO(L1): serve TLS with the ts.net certificate on the tailnet IP.
		log.Println("identity: tailscale (WhoIs); listeners are plain HTTP until TLS lands")
	default: // "dev"; config.Load only accepts it on loopback listeners
		// Proxy callers send X-Dev-Caller: tag:<app>; the UI defaults to user:me so a plain browser works.
		proxyID, uiID = identity.Dev{}, identity.Dev{Default: "user:me"}
		log.Println("*** DEV MODE: caller identity is NOT authenticated. Localhost only. ***")
	}
	px, err := proxy.New(cfg, proxyID, al, policy.Authorizer{})
	if err != nil {
		log.Fatal(err)
	}

	errc := make(chan error, 2)
	go func() {
		log.Printf("proxy listening on http://%s", cfg.ProxyListen)
		errc <- http.ListenAndServe(cfg.ProxyListen, px)
	}()
	go func() {
		log.Printf("UI listening on http://%s", cfg.UIListen)
		errc <- http.ListenAndServe(cfg.UIListen, ui.Handler(ui.Options{Identity: uiID, Owner: cfg.OwnerLogin, Dev: cfg.Identity == "dev"}, al, px))
	}()
	log.Fatal(<-errc)
}
