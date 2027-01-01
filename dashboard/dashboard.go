package dashboard

import (
	"bytes"
	"crypto/rand"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path"
	"strings"
	txtTemplate "text/template"
	"time"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/api/dns"
	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/router"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/storage"
)

var (
	//go:embed assets
	assetsFS embed.FS

	//go:embed views
	templateFS embed.FS
)

// Dashboard is a dashboard user interface.
type Dashboard struct {
	mgr      *mgr.Manager
	instance instance

	assetServer http.Handler
	assetsEtag  string

	tokenSecret []byte

	htmlTemplates map[string]*template.Template
	txtTemplates  *txtTemplate.Template
}

// instance is an interface subset of inst.Ance.
type instance interface {
	Version() string
	Config() *config.Config
	Identity() *m.Address
	Storage() storage.Storage
	State() *state.State
	API() *httpapi.API
	DNS() *dns.Server
	Router() *router.Router
	Peering() *peering.Peering
}

// New adds a dashboard to the given instance.
func New(instance instance) (*Dashboard, error) {
	etag, err := filesETag(assetsFS)
	if err != nil {
		return nil, fmt.Errorf("load assets: %w", err)
	}
	d := &Dashboard{
		mgr:         mgr.New("dashboard"),
		instance:    instance,
		assetServer: http.FileServerFS(assetsFS),
		assetsEtag:  etag,
	}
	d.registerRoutes()

	// Generate token secret: crypto/rand.Read never returns an error; it
	// crashes the program instead. The secret keys the request tokens, and
	// stays in this process.
	d.tokenSecret = make([]byte, tokenSecretSize)
	_, err = rand.Read(d.tokenSecret)
	if err != nil {
		return nil, fmt.Errorf("generate token secret: %w", err)
	}

	// Load templates from embedded data.
	err = d.loadTemplates(templateFS)
	if err != nil {
		return nil, fmt.Errorf("load templates: %w", err)
	}

	return d, nil
}

// Manager returns the module's manager.
func (d *Dashboard) Manager() *mgr.Manager {
	return d.mgr
}

// Start starts the router.
func (d *Dashboard) Start() error {
	return nil
}

// Stop stops the router.
func (d *Dashboard) Stop() error {
	return nil
}

func (d *Dashboard) registerRoutes() {
	// The login page needs the assets. They and their ETag are the same for
	// every router of a release, so they tell nothing about this one.
	d.instance.API().HandlePublicFunc("/assets/", d.serveAssets)
	d.instance.API().HandlePublicFunc(config.OpenDomain+"/assets/", d.serveAssets)
	d.instance.API().SetLoginPage(d.loginPage)

	d.registerViews()
}

// filesETag returns an ETag for the files, which changes with their names and
// content only.
func filesETag(files fs.FS) (string, error) {
	// crop.NewValueHasher writes every field with its position, type and length,
	// so that no two sets of files hash the same input. It needs a hash that is
	// not nil: crop.Hash.New returns nil only for an unknown name, and BLAKE3 is
	// a constant. Sum, called once, appends the digest to nil: a new slice. The
	// files are part of the program, and the hash protects nothing: it only
	// tells the files of one release from those of another.
	vh := crop.NewValueHasher(crop.BLAKE3.New())
	err := fs.WalkDir(files, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}
		vh.AddString(name)
		vh.Add(data)
		return nil
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`"%x"`, vh.Sum(nil)), nil
}

func (d *Dashboard) serveAssets(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Cache-Control", "public, max-age=10")
	w.Header().Add("Etag", d.assetsEtag)
	if r.Header.Get("If-None-Match") == d.assetsEtag {
		http.Error(w, "", http.StatusNotModified)
		return
	}

	d.assetServer.ServeHTTP(w, r)
}

// templateFuncs are the functions of the templates, besides those of Go.
var templateFuncs = map[string]any{"filesizeformat": formatSize}

// formatSize returns a number of bytes for people to read, such as "1.5 MB", in
// units of 1024 of the one before.
func formatSize(size uint64) string {
	if size < 1<<10 {
		return fmt.Sprintf("%d bytes", size)
	}
	value, unit := float64(size)/(1<<10), "KB"
	for _, next := range []string{"MB", "GB", "TB", "PB"} {
		if value < 1<<10 {
			break
		}
		value, unit = value/(1<<10), next
	}
	return strings.TrimSuffix(fmt.Sprintf("%.1f", value), ".0") + " " + unit
}

func (d *Dashboard) loadTemplates(baseFS fs.FS) error {
	// Load html templates.
	includeTemplates, err := template.New("").Funcs(templateFuncs).ParseFS(baseFS, "views/include/*.html")
	if err != nil {
		return fmt.Errorf("load include templates: %w", err)
	}
	// Parse every page template together with the includes.
	views, err := fs.ReadDir(baseFS, "views")
	if err != nil {
		return fmt.Errorf("load page names: %w", err)
	}
	d.htmlTemplates = make(map[string]*template.Template)
	for _, view := range views {
		if view.IsDir() || !strings.HasSuffix(view.Name(), ".html") {
			continue
		}
		cloned, err := includeTemplates.Clone()
		if err != nil {
			return fmt.Errorf("clone include templates: %w", err)
		}
		pageTmpl, err := cloned.ParseFS(baseFS, path.Join("views", view.Name()))
		if err != nil {
			return fmt.Errorf("parse page %s template: %w", view.Name(), err)
		}
		d.htmlTemplates[view.Name()] = pageTmpl
	}

	// Load txt templates.
	d.txtTemplates, err = txtTemplate.New("").Funcs(templateFuncs).ParseFS(baseFS, "views/*.txt")
	if err != nil {
		return fmt.Errorf("load txt templates: %w", err)
	}

	return nil
}

type renderingData struct {
	RouterID  netip.Addr
	RouterIDA string
	RouterIDB string
	Version   string
	Hostname  string
	Started   time.Time
	Uptime    time.Duration
	Page      any
}

var (
	html  = "html"
	plain = "plain"
)

// render renders the page templateName with data, as HTML or as text by what
// the request accepts.
func (d *Dashboard) render(w http.ResponseWriter, r *http.Request, templateName string, data any) {
	d.renderStatus(w, r, templateName, http.StatusOK, data)
}

// renderStatus renders like render, with the HTTP status code status.
func (d *Dashboard) renderStatus(w http.ResponseWriter, r *http.Request, templateName string, status int, data any) {
	var err error

	// Build render data set.
	hostname, _ := os.Hostname()
	id := d.instance.Identity().IP.StringExpanded()
	renderData := &renderingData{
		RouterID:  d.instance.Identity().IP,
		RouterIDA: id[:19],
		RouterIDB: id[20:],
		Version:   d.instance.Version(),
		Hostname:  hostname,
		Started:   d.instance.Config().Started(),
		Uptime:    d.instance.Config().Uptime(),
		Page:      data,
	}

	// Reload templates in dev mode.
	if d.instance.Config().DevMode() {
		// TODO: Not concurrency safe.
		err := d.loadTemplates(os.DirFS("../../dashboard"))
		if err != nil {
			http.Error(w, fmt.Sprintf("failed to load templates: %s", err), http.StatusInternalServerError)
			return
		}
	}

	// Find out which content type to use.
	contentType := html
	accept := r.Header.Get("Accept")
	userAgent := strings.ToLower(r.Header.Get("User-Agent"))
	switch {
	case strings.Contains(accept, "text/html"):
		contentType = html
	case strings.Contains(accept, "text/plain"):
		contentType = plain
	case strings.Contains(userAgent, "curl"):
		contentType = plain
	}
	w.Header().Set("Content-Type", "text/"+contentType+"; charset=utf-8")
	w.WriteHeader(status)

	// Render the page before writing it, to tell a broken template from a client that
	// does not take the page.
	var page bytes.Buffer
	switch contentType {
	case plain:
		err = d.txtTemplates.ExecuteTemplate(&page, templateName+".txt", renderData)
	case html:
		fallthrough
	default:
		templateName += ".html"
		tmpl, ok := d.htmlTemplates[templateName]
		if ok {
			err = tmpl.ExecuteTemplate(&page, templateName, renderData)
		} else {
			err = fmt.Errorf("template %q not found", templateName)
		}
	}

	// Log render error.
	if err != nil {
		d.mgr.Error(
			"failed to render",
			"template", templateName,
			"err", err,
		)
	}

	// An error is one of the connection, which the client sees too. Do not log it: a
	// program on the device of another router, which need not be logged in, could
	// else fill the disk with requests whose answers it does not take.
	_, _ = page.WriteTo(w)
}
