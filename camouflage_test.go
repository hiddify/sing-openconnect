package openconnect

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"
)

const (
	testCamouflageSecret = "MySecret@%2Bx"
	testAuthForm         = `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-request"><auth id="main"><form method="post" action="/auth"><input type="password" name="password" label="Password:"/></form></auth></config-auth>`
	testAuthComplete     = `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="complete"><session-token>cookie</session-token><auth id="success"/></config-auth>`
)

type camouflagedServer struct {
	*httptest.Server
	access       sync.Mutex
	requests     []string
	logins       int
	rejectCookie int
	redirectTo   string
}

// newCamouflagedServer answers as worker-vpn.c and worker-auth.c of ocserv with camouflage = true.
func newCamouflagedServer(t *testing.T) *camouflagedServer {
	server := &camouflagedServer{}
	server.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		server.access.Lock()
		defer server.access.Unlock()
		server.requests = append(server.requests, r.Method+" "+r.RequestURI)
		if r.Method == http.MethodConnect {
			if server.rejectCookie > 0 {
				server.rejectCookie--
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.URL.RawQuery != testCamouflageSecret {
			w.Header().Set("WWW-Authenticate", `Basic realm="Restricted"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if server.redirectTo != "" {
			http.Redirect(w, r, server.redirectTo, http.StatusFound)
			return
		}
		if strings.Contains(string(body), "<password>right</password>") {
			server.logins++
			fmt.Fprint(w, testAuthComplete)
			return
		}
		fmt.Fprint(w, testAuthForm)
	}))
	t.Cleanup(server.Close)
	return server
}

func (s *camouflagedServer) seen() ([]string, int) {
	s.access.Lock()
	defer s.access.Unlock()
	return append([]string(nil), s.requests...), s.logins
}

func startCamouflageClient(t *testing.T, server *camouflagedServer, secret string) *Client {
	ctx, cancel := context.WithCancel(context.Background())
	tlsConfig := server.Client().Transport.(*http.Transport).TLSClientConfig
	client, err := NewClient(ClientOptions{
		Context: ctx, Server: server.URL, Username: "user", Password: "right", CamouflageSecret: secret,
		Dialer: N.SystemDialer, NoUDP: true, HTTPKeepAliveDisabled: true,
		TLSConfig: ClientTLSOptions{Config: tlsConfig},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = client.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = client.Close()
	})
	return client
}

func waitUntil(t *testing.T, server *camouflagedServer, condition func(requests []string, logins int) bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if condition(server.seen()) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	requests, logins := server.seen()
	t.Fatalf("timed out: %d logins, requests %q", logins, requests)
}

func hasConnect(requests []string) bool {
	return strings.Contains(strings.Join(requests, "\n"), "CONNECT ")
}

func TestCamouflageSecretOnEveryRequest(t *testing.T) {
	server := newCamouflagedServer(t)
	startCamouflageClient(t, server, testCamouflageSecret)
	waitUntil(t, server, func(requests []string, _ int) bool { return hasConnect(requests) })
	requests, _ := server.seen()
	for _, request := range requests {
		if strings.HasPrefix(request, "CONNECT ") {
			break
		}
		if !strings.HasSuffix(request, "?"+testCamouflageSecret) {
			t.Fatalf("request without the secret as it is: %q", request)
		}
	}
	if !strings.Contains(strings.Join(requests, "\n"), "POST /auth?") {
		t.Fatalf("the form action lost the secret: %q", requests)
	}
}

func TestCamouflageRejectedCookieSignsInAgain(t *testing.T) {
	server := newCamouflagedServer(t)
	server.rejectCookie = 1
	startCamouflageClient(t, server, testCamouflageSecret)
	waitUntil(t, server, func(_ []string, logins int) bool { return logins >= 2 })
}

func TestWithoutCamouflageSecretNothingIsAdded(t *testing.T) {
	server := newCamouflagedServer(t)
	startCamouflageClient(t, server, "")
	waitUntil(t, server, func(requests []string, _ int) bool { return len(requests) > 0 })
	requests, logins := server.seen()
	if strings.Contains(strings.Join(requests, "\n"), "?") || logins != 0 {
		t.Fatalf("unexpected requests %q", requests)
	}
}

func TestCamouflageSecretStaysOnTheServer(t *testing.T) {
	other := newCamouflagedServer(t)
	server := newCamouflagedServer(t)
	server.redirectTo = other.URL + "/elsewhere"
	startCamouflageClient(t, server, testCamouflageSecret)
	waitUntil(t, other, func(requests []string, _ int) bool { return len(requests) > 0 })
	requests, _ := other.seen()
	for _, request := range requests {
		if strings.Contains(request, "?") {
			t.Fatalf("the secret reached another server: %q", request)
		}
	}
}

func TestCamouflageRoundTripper(t *testing.T) {
	serverURL, _ := parseServerURL("vpn.example.com")
	failing := &http.Client{Transport: &camouflageRoundTripper{
		base: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("sent %d", len(request.URL.RawQuery))
		}),
		camouflage: &camouflage{serverURL: serverURL, secret: "hidden"},
	}}
	for _, test := range []struct{ url, sent string }{
		{"https://vpn.example.com/", "sent 6"},
		{"https://VPN.example.com:443/", "sent 6"},
		{"https://vpn.example.com/?a=1", "sent 10"},
		{"https://vpn.example.com/?hidden", "sent 6"},
		{"https://vpn.example.com/?hidden&a=1", "sent 10"},
		{"https://vpn.example.com:8443/", "sent 0"},
		{"https://other.example.com/", "sent 0"},
	} {
		_, err := failing.Get(test.url)
		if err == nil || !strings.HasSuffix(err.Error(), test.sent) {
			t.Errorf("%s: %v, want %s", test.url, err, test.sent)
		}
		if !strings.Contains(test.url, "hidden") && strings.Contains(err.Error(), "hidden") {
			t.Errorf("the error holds the secret: %v", err)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func TestCamouflageSecretValidation(t *testing.T) {
	for _, options := range []ClientOptions{
		{Server: "vpn.example.com", CamouflageSecret: "a b"},
		{Server: "vpn.example.com", CamouflageSecret: "a\r\nHost: x"},
		{Server: "vpn.example.com", CamouflageSecret: "hunter2", Flavor: FlavorGP},
	} {
		if _, err := NewClient(options); err == nil {
			t.Errorf("%q with flavor %q was accepted", options.CamouflageSecret, options.Flavor)
		} else if strings.Contains(err.Error(), options.CamouflageSecret) {
			t.Errorf("the error holds the secret: %v", err)
		}
	}
}
