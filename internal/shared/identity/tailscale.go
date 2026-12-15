package identity

import (
	"context"
	"net/http"
	"strings"
	"time"

	"tailscale.com/client/tailscale/apitype"
)

// WhoIsClient is the part of tailscale.com/client/local.Client that Tailscale
// uses, so tests can fake it.
type WhoIsClient interface {
	WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)
}

// Tailscale identifies callers by asking the local tailscaled who owns the
// connection's remote address (design §4.4). It fails closed: anything it
// cannot positively identify is ErrUnknown.
type Tailscale struct {
	Client  WhoIsClient
	Timeout time.Duration // default 2s
}

func (t Tailscale) Caller(r *http.Request) (Caller, error) {
	if t.Client == nil || r.RemoteAddr == "" {
		return Caller{}, ErrUnknown
	}
	timeout := t.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	who, err := t.Client.WhoIs(ctx, r.RemoteAddr)
	if err != nil || who == nil || who.Node == nil {
		return Caller{}, ErrUnknown
	}
	node := who.Node
	name := strings.TrimSuffix(node.ComputedName, ".")

	// Tagged nodes are apps (tag:fly); their "user" is the tag owner, so tags win.
	if len(node.Tags) > 0 {
		return Caller{
			Kind: "tag",
			Name: strings.TrimPrefix(node.Tags[0], "tag:"),
			Node: name,
			Tags: append([]string(nil), node.Tags...),
		}, nil
	}
	if who.UserProfile == nil || who.UserProfile.LoginName == "" {
		return Caller{}, ErrUnknown
	}
	return Caller{Kind: "user", Name: who.UserProfile.LoginName, Node: name}, nil
}
