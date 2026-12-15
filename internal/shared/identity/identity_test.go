package identity

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

type fakeWhoIs struct {
	resp *apitype.WhoIsResponse
	err  error
	got  string
}

func (f *fakeWhoIs) WhoIs(_ context.Context, addr string) (*apitype.WhoIsResponse, error) {
	f.got = addr
	return f.resp, f.err
}

func req(remote string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = remote
	return r
}

func TestTailscaleCaller(t *testing.T) {
	cases := []struct {
		name   string
		client WhoIsClient
		remote string
		want   Caller
		fail   bool
	}{
		{"tagged node", &fakeWhoIs{resp: &apitype.WhoIsResponse{
			Node:        &tailcfg.Node{ComputedName: "fly-app", Tags: []string{"tag:fly"}},
			UserProfile: &tailcfg.UserProfile{LoginName: "tagged-devices"},
		}}, "100.64.0.2:1234", Caller{Kind: "tag", Name: "fly", Node: "fly-app", Tags: []string{"tag:fly"}}, false},
		{"tags win over user", &fakeWhoIs{resp: &apitype.WhoIsResponse{
			Node:        &tailcfg.Node{ComputedName: "x", Tags: []string{"tag:b", "tag:a"}},
			UserProfile: &tailcfg.UserProfile{LoginName: "me@example.com"},
		}}, "100.64.0.2:1", Caller{Kind: "tag", Name: "b", Node: "x", Tags: []string{"tag:b", "tag:a"}}, false},
		{"user node", &fakeWhoIs{resp: &apitype.WhoIsResponse{
			Node:        &tailcfg.Node{ComputedName: "laptop"},
			UserProfile: &tailcfg.UserProfile{LoginName: "me@example.com"},
		}}, "100.64.0.3:1", Caller{Kind: "user", Name: "me@example.com", Node: "laptop"}, false},
		{"untagged, no user", &fakeWhoIs{resp: &apitype.WhoIsResponse{Node: &tailcfg.Node{}}}, "100.64.0.3:1", Caller{}, true},
		{"nil node", &fakeWhoIs{resp: &apitype.WhoIsResponse{}}, "100.64.0.3:1", Caller{}, true},
		{"nil response", &fakeWhoIs{}, "100.64.0.3:1", Caller{}, true},
		{"whois error", &fakeWhoIs{err: errors.New("peer not found")}, "192.168.1.5:1", Caller{}, true},
		{"empty remote", &fakeWhoIs{}, "", Caller{}, true},
		{"nil client", nil, "100.64.0.3:1", Caller{}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := Tailscale{Client: c.client}.Caller(req(c.remote))
			if c.fail {
				if !errors.Is(err, ErrUnknown) {
					t.Fatalf("err = %v, want ErrUnknown", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Kind != c.want.Kind || got.Name != c.want.Name || got.Node != c.want.Node ||
				len(got.Tags) != len(c.want.Tags) {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestTailscalePassesRemoteAddr(t *testing.T) {
	f := &fakeWhoIs{resp: &apitype.WhoIsResponse{
		Node: &tailcfg.Node{Tags: []string{"tag:fly"}},
	}}
	Tailscale{Client: f}.Caller(req("100.64.0.9:5555"))
	if f.got != "100.64.0.9:5555" {
		t.Errorf("WhoIs called with %q", f.got)
	}
}

func TestHasAnyTag(t *testing.T) {
	c := Caller{Kind: "tag", Tags: []string{"tag:fly", "tag:x"}}
	for _, tc := range []struct {
		allowed []string
		want    bool
	}{
		{[]string{"tag:fly"}, true},
		{[]string{"tag:y", "tag:x"}, true},
		{[]string{"tag:y"}, false},
		{nil, false},
	} {
		if got := c.HasAnyTag(tc.allowed); got != tc.want {
			t.Errorf("HasAnyTag(%v) = %v, want %v", tc.allowed, got, tc.want)
		}
	}
	if (Caller{Kind: "user", Name: "me"}).HasAnyTag([]string{"tag:fly"}) {
		t.Error("user without tags must not match")
	}
}
