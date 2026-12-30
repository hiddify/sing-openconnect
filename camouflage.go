package openconnect

import (
	"net/http"
	"net/url"
	"strings"
)

// camouflage is what an ocserv with camouflage = true wants to see before it answers as a VPN server:
// its camouflage_secret, first in the query of a GET or POST. It checks this once per connection.
type camouflage struct {
	serverURL *url.URL
	secret    string
}

// camouflageRoundTripper adds the secret below http.Client, so the URLs the authentication keeps,
// resolves and reports in errors never hold it, and form actions and redirects do not lose it.
type camouflageRoundTripper struct {
	base       http.RoundTripper
	camouflage *camouflage
}

func (t *camouflageRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	secret := t.camouflage.secret
	query := request.URL.RawQuery
	// A redirect may lead to another host, which must not learn the secret.
	if !sameEndpoint(request.URL, t.camouflage.serverURL) || query == secret || strings.HasPrefix(query, secret+"&") {
		return t.base.RoundTrip(request)
	}
	camouflaged := request.Clone(request.Context())
	camouflaged.URL.RawQuery = secret
	if query != "" {
		camouflaged.URL.RawQuery += "&" + query
	}
	response, err := t.base.RoundTrip(camouflaged)
	if response != nil {
		response.Request = request
	}
	return response, err
}
