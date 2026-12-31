package httpapi

import (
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

	handlers *http.ServeMux
	// visitToken is the cookie of a visit, which guards the handlers.
	visitToken string
}

// instance is an interface subset of inst.Ance.
type instance interface {
	Version() string
	Config() *config.Config
	Identity() *m.Address
	State() *state.State
}

// New returns a new HTTP API.
func New(instance instance, ln net.Listener) (*API, error) {
	// Create HTTP server.
	api := &API{
		mgr:                mgr.New("api"),
		instance:           instance,
		httpServerListener: ln,
		handlers:           http.NewServeMux(),
		visitToken:         newVisitToken(),
	}
	api.httpServer = &http.Server{
		Handler:      api,
		ReadTimeout:  time.Second,
		WriteTimeout: time.Second,
	}

	return api, nil
}

// Manager returns the module's manager.
func (api *API) Manager() *mgr.Manager {
	return api.mgr
}

// Start starts the API.
func (api *API) Start() error {
	api.mgr.Go("http server", api.httpServerWorker)

	return nil
}

// Stop stops the API.
func (api *API) Stop() error {
	if err := api.httpServer.Close(); err != nil {
		api.mgr.Error("failed to stop http server", "err", err)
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

func (api *API) httpServerWorker(w *mgr.WorkerCtx) error {
	// Configure server.
	api.httpServer.ErrorLog = slog.NewLogLogger(w.Logger().Handler(), slog.LevelWarn)

	// Start serving.
	err := api.httpServer.Serve(api.httpServerListener)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// ServeHTTP implements the HTTP server handler.
func (api *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = api.mgr.Do("request", func(wkr *mgr.WorkerCtx) error {
		api.handleRequest(wkr, w, r)
		return nil
	})
}

func (api *API) handleRequest(wkr *mgr.WorkerCtx, w http.ResponseWriter, r *http.Request) {
	// Set retrievable request context.
	r = r.WithContext(wkr.AddToCtx(wkr.Ctx()))

	// Capture status code for logging.
	statusCodeWriter := NewStatusCodeWriter(w, r)

	// Log request.
	started := time.Now()
	logged := false
	defer func() {
		if !logged {
			logLevel := slog.LevelDebug
			switch {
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
				"method", r.Method,
				"status", statusCodeWriter.Status,
				"path", r.URL.Path,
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
				"method", r.Method,
				"path", r.URL.Path,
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

	// Check the host before the origin, which is only compared with it.
	if !api.hostAllowed(r.Host) {
		where := "http://router.myco or http://[fd00::b909] on the device that runs Mycoria"
		if api.instance.Config().APIListen.IsValid() {
			where = "the dashboard under its IP address, or as localhost"
		}
		http.Error(w, "Host Not Allowed: Open "+where+".", http.StatusForbidden)
		wkr.Warn(
			"request denied: host not allowed",
			"host", r.Host,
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
			wkr.Warn(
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
			wkr.Warn(
				"request denied: failed to parse origin header",
				"err", err,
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
			wkr.Warn(
				"request denied: origin not allowed",
				"origin", origin,
				"host", r.Host,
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
		wkr.Warn(
			"request denied: made by a page of another site",
			"host", r.Host,
			"remote", r.RemoteAddr,
		)
		logged = true
		return
	}

	// Check the visit.
	if !api.visit(statusCodeWriter, r) {
		return
	}

	// Handle with registered handler.
	api.handlers.ServeHTTP(statusCodeWriter, r)
}

// fromOtherSite reports whether the browser says that a page of another origin
// made the request, other than by a link: links must work, such as those to
// /open/, and a page learns nothing from the answer to one. Browsers only say so
// to hosts that they trust, which are localhost and those with HTTPS. For the
// others, the cookie of the visit, which they do not send with what a page
// loads, and Cross-Origin-Resource-Policy keep other sites out.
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

// hostAllowed reports whether the API answers requests with the given Host
// header. The header holds the name that the browser opened, with or without a
// port. A website can point its own name at the API, which is called DNS
// rebinding. The browser then takes the API for a part of the website, and lets
// it read the dashboard and use its request tokens. So only the API's own
// address and domains are allowed, and the names that the config resolves to it.
// Domain mappings are not, as a website can propose one to the user. Nor is
// localhost: browsers send its cookies to every port, and so to other services,
// which could then use the dashboard.
//
// If the config sets an address to listen on, localhost and every IP address are
// allowed too: a website can point neither at the router. The address need not
// be the one that the API listens on, as with a tunnel or a forwarded port.
func (api *API) hostAllowed(host string) bool {
	c := api.instance.Config()
	hostURL := url.URL{Host: host}
	name := strings.ToLower(hostURL.Hostname()) // Without port and brackets.

	ip, err := netip.ParseAddr(name)
	if err == nil {
		return ip == config.DefaultAPIAddress || c.APIListen.IsValid()
	}
	return slices.Contains(config.DefaultAPIDomains, name) ||
		c.Resolve[name] == config.DefaultAPIAddress ||
		(name == "localhost" && c.APIListen.IsValid())
}
