package httpapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/state"
)

// API is an HTTP API manager.
type API struct {
	mgr      *mgr.Manager
	instance instance

	httpServer         *http.Server
	httpServerListener net.Listener
	// remoteServer serves the routers in system.dashboard_for, see ServeRemote; it
	// is nil if there are none.
	remoteServer         *http.Server
	remoteServerListener net.Listener

	handlers *http.ServeMux
	// public holds the patterns of the handlers that need neither a visit nor a
	// login.
	public map[string]struct{}

	// visitToken is the cookie of a visit, which guards the handlers without
	// the login.
	visitToken string
	// login guards the handlers if the config asks for it, see
	// config.Config.DashboardNeedsLogin; else it is nil.
	login     *Login
	loginPage func(w http.ResponseWriter, r *http.Request, badCode bool)
}

// loginPath is the path of the links that log a browser in, and then open the
// dashboard. A code logs in on every other path too, see logIn.
const loginPath = "/login"

// remoteTimeout is how long another router may take to send a request, which is
// longer than this device may, and to take the part of the answer that the listener
// does not keep for it: a big page needs seconds over a slow link.
const remoteTimeout = 10 * time.Second

// maxRemoteRequest is how many bytes the header of a request of another router
// may have, and its body, which a handler keeps in memory.
const maxRemoteRequest = 64 << 10

// instance is an interface subset of inst.Ance.
type instance interface {
	Version() string
	Config() *config.Config
	Identity() *m.Address
	State() *state.State
}

// New returns a new HTTP API, which serves ln, or only other routers if that is
// nil, see ServeRemote. If the config asks for a login, it uses a copy of
// loginKey, see NewLogin; without one, it makes a key of its own, so that every
// login ends with the API. All handlers must be registered before it starts.
func New(instance instance, ln net.Listener, loginKey []byte) (*API, error) {
	var login *Login
	if instance.Config().DashboardNeedsLogin() {
		if len(loginKey) == 0 {
			// crop.NewSecret returns as many random bytes, at least 32.
			loginKey = crop.NewSecret(32)
			defer clear(loginKey) // The login has a copy.
		}
		var err error
		login, err = NewLogin(loginKey)
		if err != nil {
			return nil, fmt.Errorf("create login: %w", err)
		}
	}

	// Create HTTP server.
	api := &API{
		mgr:                mgr.New("api"),
		instance:           instance,
		httpServerListener: ln,
		handlers:           http.NewServeMux(),
		public:             make(map[string]struct{}),
		visitToken:         newVisitToken(),
		login:              login,
	}
	// Only who is logged in gets here, see logIn. The dashboard takes every other
	// path of the open domain.
	for _, host := range []string{"", config.OpenDomain} {
		api.HandleFunc("GET "+host+loginPath, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/", http.StatusSeeOther)
		})
	}
	api.httpServer = &http.Server{
		Handler:      api,
		ReadTimeout:  time.Second,
		WriteTimeout: 10 * time.Second, // A handler that saves something waits for the disk.
	}

	return api, nil
}

// Manager returns the module's manager.
func (api *API) Manager() *mgr.Manager {
	return api.mgr
}

// ServeRemote makes the API serve the routers in system.dashboard_for on ln, a
// listener at this router's address that only they reach. A program on the device
// of one of them, which need not be logged in, could open a connection from every
// port and use up the memory of a small router, so ln must bound the connections
// and what each of them keeps, also after the API closed them, as
// netstack.NetStack.ListenTCPForRouters does. The API closes those that take
// longer than remoteTimeout. Call it before Start.
func (api *API) ServeRemote(ln net.Listener) {
	api.remoteServerListener = ln
	api.remoteServer = &http.Server{
		Handler: http.MaxBytesHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			api.serve(w, r, true)
		}), maxRemoteRequest),
		ReadTimeout:    remoteTimeout,
		WriteTimeout:   remoteTimeout,
		MaxHeaderBytes: maxRemoteRequest,
	}
}

// Start starts the API.
func (api *API) Start() error {
	if api.httpServerListener != nil {
		api.mgr.Go("http server", func(w *mgr.WorkerCtx) error {
			return serveHTTP(w, api.httpServer, api.httpServerListener)
		})
	}
	if api.remoteServer != nil {
		api.mgr.Go("remote http server", func(w *mgr.WorkerCtx) error {
			return serveHTTP(w, api.remoteServer, api.remoteServerListener)
		})
	}

	return nil
}

// Stop stops the API.
func (api *API) Stop() error {
	if err := api.httpServer.Close(); err != nil {
		api.mgr.Error("failed to stop http server", "err", err)
	}
	if api.remoteServer != nil {
		err := api.remoteServer.Close()
		if err != nil {
			api.mgr.Error("failed to stop remote http server", "err", err)
		}
	}
	return nil
}

// Handle registers the handler for the given pattern. If a handler already exists for pattern, Handle panics.
func (api *API) Handle(pattern string, handler http.Handler) {
	api.handlers.Handle(pattern, handler)
}

// HandleFunc registers the handler function for the given pattern.
func (api *API) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	api.handlers.HandleFunc(pattern, handler)
}

// HandlePublicFunc registers the handler function for the given pattern, like
// HandleFunc, but it also gets the requests without a visit or a login: those
// of any program on the host and any website. It must neither reveal anything
// about the router nor change it.
func (api *API) HandlePublicFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	api.handlers.HandleFunc(pattern, handler)
	api.public[pattern] = struct{}{}
}

// SetLoginPage sets the function that answers who is not logged in with the
// page that asks for a code; badCode is whether the request had one that is
// not valid. The page must reveal nothing about the router.
func (api *API) SetLoginPage(page func(w http.ResponseWriter, r *http.Request, badCode bool)) {
	api.loginPage = page
}

// LoginURL returns a URL that logs a browser in to the dashboard at base, a URL
// of URL or RemoteURL, once and within LoginCodeLifetime, or base if the dashboard
// needs no login.
func (api *API) LoginURL(base string) (string, error) {
	if api.login == nil {
		return base, nil
	}
	code, err := api.login.NewCode()
	if err != nil {
		return "", err
	}
	return LoginURL(base, code), nil
}

func serveHTTP(w *mgr.WorkerCtx, server *http.Server, ln net.Listener) error {
	// Configure server.
	server.ErrorLog = slog.NewLogLogger(w.Logger().Handler(), slog.LevelWarn)

	// Start serving.
	err := server.Serve(ln)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// ServeHTTP implements the HTTP server handler, for requests of this device.
func (api *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	api.serve(w, r, false)
}

// remoteKey is the key of the request context's value for IsRemote.
type remoteKey struct{}

// IsRemote reports whether a request that a handler of the API got is of another
// router, see API.ServeRemote. On its device, the API's own address and domains
// are those of its own router.
func IsRemote(r *http.Request) bool {
	remote, _ := r.Context().Value(remoteKey{}).(bool)
	return remote
}

// serve answers a request; remote is whether it is of another router, see
// ServeRemote.
func (api *API) serve(w http.ResponseWriter, r *http.Request, remote bool) {
	_ = api.mgr.Do("request", func(wkr *mgr.WorkerCtx) error {
		api.handleRequest(wkr, w, r, remote)
		return nil
	})
}

// maxLogText is how many bytes of a text from a request the log gets.
const maxLogText = 200

// logText returns the text from a request as the log gets it, cut to maxLogText
// bytes: a header may have 1 MB, so that a website whose requests are refused could
// else fill the disk in minutes.
func logText(text string) string {
	if len(text) <= maxLogText {
		return text
	}
	return text[:maxLogText] + "..."
}

func (api *API) handleRequest(wkr *mgr.WorkerCtx, w http.ResponseWriter, r *http.Request, remote bool) {
	// Set retrievable request context.
	r = r.WithContext(context.WithValue(wkr.AddToCtx(wkr.Ctx()), remoteKey{}, remote))

	// Capture status code for logging.
	statusCodeWriter := NewStatusCodeWriter(w, r)

	// By default, log what is refused or fails, but not for other routers: a program
	// on one of their devices, which need not be logged in, could else fill the disk
	// with the paths and hosts that it asks for. Only a panic is logged for them too.
	refusedLevel := slog.LevelWarn
	if remote {
		refusedLevel = slog.LevelDebug
	}

	// Log request.
	started := time.Now()
	logged := false
	defer func() {
		if !logged {
			logLevel := slog.LevelDebug
			switch {
			case remote:
			case statusCodeWriter.Status >= 500:
				logLevel = slog.LevelError
			case statusCodeWriter.Status >= 400 &&
				strings.HasSuffix(r.URL.Path, ".map"):
				logLevel = slog.LevelDebug
			case statusCodeWriter.Status >= 400:
				logLevel = slog.LevelWarn
			}
			wkr.Log(
				logLevel,
				"request",
				"method", logText(r.Method),
				"status", statusCodeWriter.Status,
				"path", logText(r.URL.Path),
				"remote", r.RemoteAddr,
				"time", time.Since(started),
			)
		}
	}()

	// Recover from panic.
	defer func() {
		panicVal := recover()
		if panicVal != nil {
			// Respond with error.
			http.Error(w,
				fmt.Sprintf("internal error: %s", panicVal),
				http.StatusInternalServerError,
			)

			// Log error.
			wkr.Error(
				"request failed",
				"method", logText(r.Method),
				"path", logText(r.URL.Path),
				"err", fmt.Sprintf("panic: %s", panicVal),
				"remote", r.RemoteAddr,
				"time", time.Since(started),
			)
			logged = true
		}
	}()

	// Add security headers.
	hdr := w.Header()
	hdr.Set("Referrer-Policy", "same-origin")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("X-Frame-Options", "deny")
	hdr.Set("X-XSS-Protection", "1; mode=block")
	hdr.Set("X-DNS-Prefetch-Control", "off")
	// Browsers then keep what a page of another origin embeds, such as an image
	// or a script, from it. Without an Access-Control-Allow-Origin header, they
	// do so for what its scripts request too. Links still work.
	hdr.Set("Cross-Origin-Resource-Policy", "same-origin")

	// Add CSP Header.
	hdr.Set(
		"Content-Security-Policy",
		"default-src 'self'; "+
			"style-src 'self' 'unsafe-inline'; "+
			"img-src 'self' data: blob:",
	)

	// Check the host before the origin, which is only compared with it. With
	// the login, any host will do: a browser keeps the cookie for the name with
	// which the user logged in, and sends it to no other.
	if api.login == nil && !api.hostAllowed(r.Host, remote) {
		http.Error(w, "Host Not Allowed: "+api.hostHint(remote), http.StatusForbidden)
		wkr.Log(
			refusedLevel,
			"request denied: host not allowed",
			"host", logText(r.Host),
			"remote", r.RemoteAddr,
		)
		logged = true
		return
	}

	// Check Cross-Origin Requests.
	origin := r.Header.Get("Origin")
	if origin != "" {
		// Check for omitted origin.
		if origin == "null" {
			http.Error(w, "Cross-Origin Request Denied: Origin Header Unset.", http.StatusForbidden)
			wkr.Log(
				refusedLevel,
				"request denied: origin header is omitted",
				"remote", r.RemoteAddr,
			)
			logged = true
			return
		}

		// Parse origin URL.
		originURL, err := url.Parse(origin)
		if err != nil {
			http.Error(w, "Cross-Origin Request Denied: Invalid Origin.", http.StatusForbidden)
			wkr.Log(
				refusedLevel,
				"request denied: failed to parse origin header",
				"err", logText(err.Error()),
				"remote", r.RemoteAddr,
			)
			logged = true
			return
		}

		// Check if the Origin matches the Host.
		hostname := originURL.Hostname()
		switch {
		case originURL.Host == r.Host:
			// Origin (with port) matches Host.
		case hostname == r.Host:
			// Origin (without port) matches Host, as behind a proxy that leaves
			// the port out. A page on another port of the host gets here too,
			// but cannot read the answer, nor a request token in it.
		default:
			// Origin and Host do NOT match!
			http.Error(w, "Cross-Origin Request Denied.", http.StatusForbidden)
			wkr.Log(
				refusedLevel,
				"request denied: origin not allowed",
				"origin", logText(origin),
				"host", logText(r.Host),
				"remote", r.RemoteAddr,
			)
			logged = true
			return

			// Note: If the Host header has a port, and the Origin does not, requests
			// will also end up here, as we cannot properly check for equality.
		}
	}
	if fromOtherSite(r) {
		http.Error(w, "Cross-Origin Request Denied.", http.StatusForbidden)
		wkr.Log(
			refusedLevel,
			"request denied: made by a page of another site",
			"host", logText(r.Host),
			"remote", r.RemoteAddr,
		)
		logged = true
		return
	}

	// Check the visit or the login. Ask for the handler that will serve the
	// request rather than compare paths, which the handlers may clean up first.
	_, pattern := api.handlers.Handler(r)
	_, public := api.public[pattern]
	if !public && !api.admit(statusCodeWriter, r, remote) {
		return
	}

	// Handle with registered handler.
	api.handlers.ServeHTTP(statusCodeWriter, r)
}

// fromOtherSite reports whether the browser says that a page of another origin
// made the request, other than by a link: links must work, such as those to
// open.myco, and a page learns nothing from the answer to one. Browsers only say so
// to hosts that they trust, which are localhost and those with HTTPS. For the
// others, the cookie of the visit or the login, which they do not send with what
// a page loads, and Cross-Origin-Resource-Policy keep other sites out.
func fromOtherSite(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none": // None is the user, as with a bookmark.
		return false
	default:
		return r.Method != http.MethodGet ||
			r.Header.Get("Sec-Fetch-Mode") != "navigate" ||
			r.Header.Get("Sec-Fetch-Dest") != "document"
	}
}

// admit reports whether the request may use every handler: it is logged in, or
// part of a visit if the config asks for no login. If not, it answers the
// request; remote is whether that is of another router.
func (api *API) admit(w http.ResponseWriter, r *http.Request, remote bool) bool {
	if api.login == nil {
		return api.visit(w, r, remote)
	}
	return api.logIn(w, r)
}

// logIn reports whether the request is logged in. If it has a valid code in the
// query, it logs the browser in with it, and sends it to the page that it asked
// for, so that links from websites, such as those to open.myco, lead there. Without
// a code and a login, it answers with the login page.
func (api *API) logIn(w http.ResponseWriter, r *http.Request) bool {
	code := r.URL.Query().Get(CodeParam)
	now := time.Now()
	// Use the code first, even if the browser is logged in already: the code
	// would otherwise stay in the address, and log in whoever sees it there.
	cookie, ok := api.login.redeem(code, now)
	switch {
	case ok:
		http.SetCookie(w, cookie)
		query, _ := cutParam(r.URL.RawQuery, CodeParam)
		http.Redirect(w, r, pageURL(r, query), http.StatusSeeOther) //nolint:gosec // pageURL stays on the host.
	case api.login.loggedIn(r, now):
		return true
	case api.loginPage != nil:
		api.loginPage(w, r, code != "")
	default:
		http.Error(w, "Not logged in: run `mycoria dashboard`.", http.StatusForbidden)
	}
	return false
}

// hostAllowed reports whether the API answers requests with the given Host
// header if it asks for no login. The header holds the name that the browser
// opened, with or without a port. A website can point its own name at the API,
// which is called DNS rebinding. The browser then takes the API for a part of
// the website, and lets it read the dashboard and use its request tokens. So
// only the API's own address and domains are allowed, and the names that the
// config resolves to it. Domain mappings are not, as a website can propose one
// to the user. Nor is localhost: browsers send its cookies to every port, and so
// to other services, which could then use the dashboard.
//
// If the config sets an address to listen on and turns the login off, localhost
// and every IP address are allowed too: a website can point neither at the
// router. The address need not be the one that the API listens on, as with a
// tunnel or a forwarded port.
//
// If remote is set, the request is of another router. Then only this router's
// address is allowed, and the names that the config resolves to it: on the other
// device, the API's own address and domains are those of its own router.
func (api *API) hostAllowed(host string, remote bool) bool {
	c := api.instance.Config()
	hostURL := url.URL{Host: host}
	name := strings.ToLower(hostURL.Hostname()) // Without port and brackets.

	ip, err := netip.ParseAddr(name)
	if remote {
		own := api.instance.Identity().IP
		return ip == own || c.Resolve[name] == own
	}
	if err == nil {
		return ip == config.DefaultAPIAddress || c.APIListen.IsValid()
	}
	return slices.Contains(config.DefaultAPIDomains, name) ||
		c.Resolve[name] == config.DefaultAPIAddress ||
		(name == "localhost" && c.APIListen.IsValid())
}

// hostHint returns what to do instead of opening the API under a host that it
// refuses; for remote, see hostAllowed. With DNS rebinding, a website can read
// it: it may tell only what that knows, such as the address that it points its
// name at.
func (api *API) hostHint(remote bool) string {
	const useLogin = " To use another name or address, such as through an SSH tunnel, " +
		"set system.dashboard_login to true in the config and restart Mycoria."
	switch {
	case remote:
		own := api.instance.Identity().IP
		return "Open " + RemoteURL(own) + ". To use a .myco name, add it to resolve in the config of that router, with its address " + own.String() + ", and restart Mycoria."
	case api.instance.Config().APIListen.IsValid():
		return "Open the dashboard under its IP address, or as localhost." + useLogin
	default:
		return "Open http://router.myco or http://[fd00::b909] on the device that runs Mycoria." + useLogin
	}
}
