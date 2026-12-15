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

	// Proxy callers must send X-Dev-Caller: tag:<app>; the UI defaults to user:me so a plain browser works.
	px, err := proxy.New(cfg, identity.Dev{}, al, policy.Authorizer{})
	if err != nil {
		log.Fatal(err)
	}
	log.Println("*** DEV MODE: caller identity is NOT authenticated. Localhost only. ***")

	errc := make(chan error, 2)
	go func() {
		log.Printf("proxy listening on http://%s", cfg.ProxyListen)
		errc <- http.ListenAndServe(cfg.ProxyListen, px)
	}()
	go func() {
		log.Printf("UI listening on http://%s", cfg.UIListen)
		errc <- http.ListenAndServe(cfg.UIListen, ui.Handler(identity.Dev{Default: "user:me"}, al, px))
	}()
	log.Fatal(<-errc)
}
