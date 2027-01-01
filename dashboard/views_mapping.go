package dashboard

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"unicode"

	"golang.org/x/net/idna"

	"github.com/mycoria/mycoria/api/dns"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/storage"
)

func (d *Dashboard) mappingsPage(w http.ResponseWriter, r *http.Request) {
	// Get mappings.
	mappings, err := d.instance.Storage().QueryMappings("")
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to get mappings: %s", err), http.StatusInternalServerError)
		return
	}

	// Convert mappings to IDN domain names.
	for i, mapping := range mappings {
		if strings.Contains(mapping.Domain, "xn--") {
			idnDomain, err := idna.ToUnicode(mapping.Domain)
			if err == nil {
				mapping.Domain = idnDomain
				mappings[i] = mapping
			}
		}
	}

	// Create request token.
	rToken, err := d.CreateRequestToken(
		"manage domain mapping",
	)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to create request token: %s", err), http.StatusInternalServerError)
		return
	}

	d.render(w, r, "mappings", struct {
		*RequestToken
		Mappings []storage.StoredMapping
		OpenBase string
	}{
		RequestToken: rToken,
		Mappings:     mappings,
		OpenBase:     d.openBase(r),
	})
}

func (d *Dashboard) mappingsManage(w http.ResponseWriter, r *http.Request) {
	// Parse from data.
	if err := r.ParseForm(); err != nil {
		http.Error(w, fmt.Sprintf("Failed to parse form data: %s.", err), http.StatusInternalServerError)
		return
	}
	nonce := r.Form.Get("nonce")
	token := r.Form.Get("token")

	// Check if request token matches.
	if !d.CheckRequestToken(
		nonce,
		token,
		"manage domain mapping",
	) {
		http.Error(w, "Token mismatch.", http.StatusBadRequest)
		return
	}

	// Get domain.
	domain := r.Form.Get("domain")
	if domain == "" {
		http.Error(w, "Domain missing.", http.StatusBadRequest)
		return
	}
	punyDomain, err := idna.ToASCII(domain)
	if err == nil {
		domain = punyDomain
	}

	// Execute manage action
	switch r.Form.Get("action") {
	case "delete":
		err := d.instance.Storage().DeleteMapping(domain)
		if err != nil {
			http.Error(w, fmt.Sprintf("Failed to delete %s: %s", domain, err), http.StatusInternalServerError)
			return
		}
	default:
		http.Error(w, "Unknown action.", http.StatusBadRequest)
		return
	}

	d.mappingsPage(w, r)
}

// mappingOpenTemplate is the page that opens a domain mapping.
const mappingOpenTemplate = "mapping-open"

// openMappingData is the data of the page that opens a domain mapping. Error
// pages leave RequestToken nil, and the page shows no form then.
type openMappingData struct {
	*RequestToken

	MapDomain        string
	MapDomainCleaned string
	MapRouter        string
	MappedRouter     string
	// IDN is whether MapDomain is an internationalized domain name, which
	// has a non-ASCII rune: lowercasing alone also turns some, such as the
	// Kelvin sign, into ASCII letters. It is set only for a domain that
	// cleaned, as the page notes MapDomainCleaned with it.
	IDN bool

	Error   string
	Warning string
}

const (
	// openPath is the path of the page that opens a domain mapping, under every
	// name and address of the dashboard but config.OpenDomain, where it is /.
	openPath = "/open"
	// openDomainURL is the URL of config.OpenDomain, without a slash at the end.
	openDomainURL = "http://" + config.OpenDomain
)

// openBase returns the base of the links on the dashboard's pages that open a domain
// mapping, for openLink, which is also the address of the form that asks for one:
// open.myco if the browser can use it, else the same page of the dashboard under the
// name or address of the request.
//
// Only a request under router.myco tells that the browser finds open.myco, and finds
// this router there: not every device asks Mycoria for .myco names, and through a
// tunnel or on the device of another router, open.myco is another router. It does
// not find the dashboard there if the config sets another address for it. With the
// login, router.myco stays as well, as the user would have to log in again under the
// other name.
func (d *Dashboard) openBase(r *http.Request) string {
	c := d.instance.Config()
	// The name is without a port, so that both are on the default one.
	if r.Host == config.DashboardDomain && !c.DashboardNeedsLogin() && !c.APIListen.IsValid() {
		return openDomainURL
	}
	return openPath
}

// serviceBase returns the base of the links that open the domains of services, as
// openBase does; remote is whether the request is of another router. The browser
// then looks the domains up with the router of its own device, so that one opens
// them: here, a mapping would not help it. That router can have another release than
// this one: those up to v0.6.2 have the page under open.myco only with openPath, and
// later ones redirect to the link without it.
//
// TODO(dashboard): return openDomainURL alone — waits on routers up to v0.6.2 being
// gone from the network.
func (d *Dashboard) serviceBase(r *http.Request, remote bool) string {
	if remote {
		return openDomainURL + openPath
	}
	return d.openBase(r)
}

// openLink returns the link to the page that opens the domain for the router. base
// is one of openBase or serviceBase, or the path of the page. It escapes both
// values, as any website, and any router that advertises a service, can choose
// them: with a value such as "../\evil.example", the browser would otherwise leave
// the dashboard for a host that the value names.
func openLink(base, domain, router string) string {
	return base + "/" + url.PathEscape(domain) + "/" + url.PathEscape(router) + "/"
}

// openFormData is the data of the page that asks for a domain and its router.
type openFormData struct {
	OpenBase string // Where the form leads, under the name of the request, see mappingManualOpen.
	URL      string // The same as a whole URL, for the page as text.
}

// mappingManualOpen sends the browser to the page that opens the mapping in the
// query, or shows the form that asks for one if the query has none. The form stays
// under the name of the request, so that the page at /open works without open.myco.
func (d *Dashboard) mappingManualOpen(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	domain, router := query.Get("domain"), query.Get("router")
	if domain == "" || router == "" {
		data := openFormData{OpenBase: openPath, URL: "http://" + r.Host + openPath}
		if r.Host == config.OpenDomain {
			data = openFormData{OpenBase: openDomainURL, URL: openDomainURL}
		}
		d.render(w, r, "open", data)
		return
	}
	// Stay under the name and on the path of the request: / or /open. The first
	// segment that openLink adds is never empty, so that two slashes at the start
	// cannot name a host.
	page := openLink(strings.TrimSuffix(r.URL.Path, "/"), enteredDomain(domain), router)
	http.Redirect(w, r, page, http.StatusTemporaryRedirect) //nolint:gosec // A path, whose values openLink escaped.
}

// enteredDomain returns the .myco domain that the user entered in the form, with or
// without .myco, in any case and with spaces around it. It does not check the domain,
// so that the page that opens it can say what is wrong, and keeps the letters of an
// internationalized one, which that page shows.
func enteredDomain(entered string) string {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(entered)), ".")
	if strings.HasSuffix(domain, config.DefaultDotTLD) {
		return domain
	}
	return domain + config.DefaultDotTLD
}

// linkRest returns what follows the domain and the router in the path of a link,
// escaped as the link has it, so that the site can tell an escaped slash, as in
// AC%2FDC, from one that separates. The path has as many slashes before it as the
// pattern that matched, as the mux takes no escaped one for a separator either.
//
// A known limit: if the path has a character that it may only have escaped, such as
// the | that browsers leave, EscapedPath escapes the whole path anew, with plain
// slashes.
func linkRest(r *http.Request) string {
	parts := strings.SplitN(r.URL.EscapedPath(), "/", strings.Count(r.Pattern, "/")+1)
	return parts[len(parts)-1]
}

// redirectToRoot sends the browser from openPath, or a link that starts with it, to
// the same page without it, with the query. It builds the path from the values that
// the pattern matched, as the start of the request's path can be escaped: to cut
// that off could lead to the same path again, without an end.
func redirectToRoot(w http.ResponseWriter, r *http.Request) {
	page := "/"
	domain := r.PathValue("domain")
	if domain != "" {
		page = openLink("", domain, r.PathValue("router")) + linkRest(r)
	}
	query := url.URL{RawQuery: r.URL.RawQuery}
	http.Redirect(w, r, page+query.String(), http.StatusTemporaryRedirect) //nolint:gosec // A path, whose values are escaped.
}

func (d *Dashboard) mappingOpenPage(w http.ResponseWriter, r *http.Request) {
	// Read path values.
	data := openMappingData{
		MapDomain: r.PathValue("domain"),
		MapRouter: r.PathValue("router"),
	}

	// Check domain.
	if !strings.HasSuffix(data.MapDomain, config.DefaultDotTLD) {
		data.Error = "Invalid domain. Must end with .myco"
		d.renderStatus(w, r, mappingOpenTemplate, http.StatusBadRequest, data)
		return
	}
	cleanedDomain, ok := config.CleanDomain(data.MapDomain)
	if !ok {
		data.Error = "Invalid domain."
		d.renderStatus(w, r, mappingOpenTemplate, http.StatusBadRequest, data)
		return
	}
	data.MapDomainCleaned = cleanedDomain
	data.IDN = strings.ContainsFunc(data.MapDomain, func(r rune) bool { return r > unicode.MaxASCII })

	// Check router IP.
	routerIP, err := netip.ParseAddr(data.MapRouter)
	if err != nil || !m.RoutingAddressPrefix.Contains(routerIP) {
		data.Error = "Invalid Mycoria router address."
		d.renderStatus(w, r, mappingOpenTemplate, http.StatusBadRequest, data)
		return
	}

	// Domain mappings resolve through the DNS server, which runs on the TUN
	// device that system.disable_tun leaves out.
	dnsServer := d.instance.DNS()
	if dnsServer == nil {
		data.Error = "Domain mappings need the TUN device, which system.disable_tun turns off."
		d.renderStatus(w, r, mappingOpenTemplate, http.StatusServiceUnavailable, data)
		return
	}

	// Check if domain is used somewhere else already.
	// Check source.
	mappedRouter, lookupSource := dnsServer.Lookup(data.MapDomainCleaned)
	switch lookupSource {
	case dns.SourceNone:
		// Continue without previously mapped router.
	case dns.SourceInternal:
		data.Error = "Domain is reserved for internal use."
		d.renderStatus(w, r, mappingOpenTemplate, http.StatusConflict, data)
		return
	case dns.SourceResolveConfig:
		data.Error = "Domain is already used by resolve configuration."
		d.renderStatus(w, r, mappingOpenTemplate, http.StatusConflict, data)
		return
	case dns.SourceForbidden:
		data.Error = "Domain can have dangerous side-effects and may not be used."
		d.renderStatus(w, r, mappingOpenTemplate, http.StatusForbidden, data)
		return
	case dns.SourceFriend:
		data.Error = "Domain is already used by configured friend."
		d.renderStatus(w, r, mappingOpenTemplate, http.StatusConflict, data)
		return
	case dns.SourceMapping:
		if routerIP == mappedRouter {
			mappingOpenRedirect(w, r, data.MapDomainCleaned)
			return
		}
		// Set already mapped router.
		data.MappedRouter = mappedRouter.String()
	}

	// Create request token.
	rToken, err := d.CreateRequestToken(
		"create domain mapping",
		data.MapDomainCleaned,
		data.MapRouter,
	)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to create request token: %s", err), http.StatusInternalServerError)
		return
	}
	data.RequestToken = rToken
	d.render(w, r, mappingOpenTemplate, data)
}

func (d *Dashboard) mappingOpenSet(w http.ResponseWriter, r *http.Request) {
	// Take the request token from the body only. The query belongs to the site, which
	// gets it: a request token there would leave the router, and the site can have
	// values of its own with these names. ParseForm also fails for a query that is no
	// form, such as one with a lone percent sign, which the site may take. So ignore
	// its error: without a token from the body, the request is refused below.
	_ = r.ParseForm()
	nonce := r.PostForm.Get("nonce")
	token := r.PostForm.Get("token")

	// Check domain again.
	domain := r.PathValue("domain")
	cleanedDomain, ok := config.CleanDomain(domain)
	if !ok {
		http.Error(w, "Invalid domain.", http.StatusBadRequest)
		return
	}

	// Check if request token matches.
	router := r.PathValue("router")
	if !d.CheckRequestToken(
		nonce,
		token,
		"create domain mapping",
		cleanedDomain,
		router,
	) {
		http.Error(w, "Token mismatch.", http.StatusBadRequest)
		return
	}

	// Parse router IP.
	routerIP, err := netip.ParseAddr(router)
	if err != nil || !m.RoutingAddressPrefix.Contains(routerIP) {
		http.Error(w, "Invalid router IP.", http.StatusBadRequest)
		return
	}

	// Save new mapping.
	err = d.instance.Storage().SaveMapping(cleanedDomain, routerIP)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to save domain mapping: %s", err), http.StatusInternalServerError)
		return
	}

	// Redirect.
	mappingOpenRedirect(w, r, cleanedDomain)
}

// mappingOpenRedirect sends the browser to the domain that it opened, with the rest
// of the link and its query. The domain must be clean, see config.CleanDomain, so that
// it names no other host. Any website can choose the rest, which stays escaped, so
// that a question mark in the path does not start the query.
//
// See Other makes the browser get the site, also after the form that saved the
// mapping: with Temporary Redirect, it would send the form there, with its request
// token.
func mappingOpenRedirect(w http.ResponseWriter, r *http.Request, domain string) {
	query := url.URL{RawQuery: r.URL.RawQuery}
	http.Redirect(w, r, "http://"+domain+"/"+linkRest(r)+query.String(), http.StatusSeeOther)
}
