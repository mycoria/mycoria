package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/config/storage"
)

func init() {
	rootCmd.AddCommand(dashboardCmd)
	dashboardCmd.Flags().BoolVar(&dashboardCodeOnly, "code", false,
		"print only the code, for scripts: any URL of the dashboard logs in with /login?code=<code>")
	dashboardCmd.Flags().BoolVar(&dashboardURLOnly, "url", false, "print only the URL that logs in, for scripts")
	dashboardCmd.MarkFlagsMutuallyExclusive("code", "url")
}

var (
	dashboardCmd = &cobra.Command{
		Use:   "dashboard [page]",
		Short: "Show how to open the dashboard of the router that runs on this host, or print one of its pages",
		Long: "Print the URL of the dashboard of the router that runs on this host. " +
			"With a page, such as overview, discover, table, mappings, routers or info, print that page as text instead.\n\n" +
			"The dashboard needs a login if system.dashboard_login is true in the config, or if system.api_listen is set and system.dashboard_login is not: " +
			"then print a URL and a code that log a browser in. " +
			"The code works once, within 5 minutes, and under every name and address of the dashboard, such as http://localhost:8080 through an SSH tunnel.\n\n" +
			"If system.dashboard_for names other routers, they can open the dashboard too, at the address that this command prints for them.\n\n" +
			"The command needs access to the router's config and state directory: run it as the user who runs the router, or as root, " +
			"and with the same --dir, --config-dir, --state-dir, --config or --identity flags.",
		Example: "  mycoria dashboard\n" +
			"  mycoria dashboard table\n" +
			`  echo "http://localhost:8080/login?code=$(ssh server sudo /opt/mycoria/mycoria dashboard --code --dir /opt/mycoria)"`,
		Args: cobra.MaximumNArgs(1),
		RunE: dashboard,
	}

	dashboardCodeOnly bool
	dashboardURLOnly  bool
)

const (
	// dashboardTimeout is how long dashboard waits for a page.
	dashboardTimeout = 10 * time.Second

	// openHint tells who set an address to listen on and turned the login off
	// what that means.
	openHint = "Everyone who can reach the address in system.api_listen can use the dashboard, as system.dashboard_login is false."
)

func dashboard(cmd *cobra.Command, args []string) error {
	// Every error from here on carries its own hint, which the usage would
	// hide.
	cmd.SilenceUsage = true

	p, err := resolvePaths(*dirFlag, *configDirFlag, *stateDirFlag, *configFile)
	if err != nil {
		return err
	}
	p, err = p.withConfigDefaults()
	if err != nil {
		return err
	}
	flags := *dirFlag != "" || *configDirFlag != "" || *stateDirFlag != "" || *configFile != ""
	c, known, err := dashboardConfig(p, flags, dashboardCodeOnly || dashboardURLOnly)
	if err != nil {
		return err
	}
	login, err := loadLogin(c, p)
	if err != nil {
		return err
	}
	own, err := ownAddress(c, p, *identityFlag)
	if err != nil && !c.DashboardOnDevice() {
		return err // Else remoteHint does without the address.
	}

	switch {
	case len(args) == 1 && (dashboardCodeOnly || dashboardURLOnly):
		return errors.New("--code and --url print no page: drop them, or the page")
	case len(args) == 1 && !c.DashboardOnDevice():
		return fmt.Errorf("only the routers in system.dashboard_for can open the dashboard, at %s: to open it on this device too, set system.api_listen, such as to 127.0.0.1:8080", httpapi.RemoteURL(own))
	case len(args) == 1:
		err = printPage(cmd.Context(), os.Stdout, httpapi.URL(c, own), args[0], login)
		return defaultPageError(err, known, p.configFile)
	case !known:
		return printDefault(os.Stdout, p.configFile)
	default:
		return printLogin(os.Stdout, c, own, login, dashboardCodeOnly, dashboardURLOnly)
	}
}

// dashboardConfig returns the config of the router at the paths p, and true, or
// an empty one, as of a dashboard without a login, and false if the user cannot
// know it: another user runs the router, so that they may not read the config
// file, or there is none in the default place and no flag that says where it is.
// They can use such a dashboard, and one with a login tells them what to do. A
// script gets the error instead, as it would take a URL without a code for one
// that logs in.
func dashboardConfig(p paths, flags, script bool) (c *config.Config, known bool, err error) {
	c, err = loadConfig(p)
	if err == nil {
		return c, true, nil
	}
	c, err = unknownConfig(p.configFile, flags, script, err)
	return c, false, err
}

// unknownConfig returns what dashboardConfig does for the config at configFile
// that failed to load with the error loadErr.
func unknownConfig(configFile string, flags, script bool, loadErr error) (*config.Config, error) {
	switch {
	case errors.Is(loadErr, storage.ErrForeignKeyFile):
		return nil, foreignFileError("the config at " + configFile)
	case script:
		return nil, loadErr
	}

	f, err := os.Open(configFile)
	switch {
	case err == nil:
		_ = f.Close() // Only opened to see why the config does not load.
		return nil, loadErr
	case errors.Is(err, fs.ErrPermission), !flags && errors.Is(err, fs.ErrNotExist):
		return &config.Config{}, nil
	default:
		return nil, loadErr
	}
}

// foreignFileError returns the error for a file that holds the router's private
// key and belongs to another user, which only root can read. It takes the place
// of the router's error, which only says to change the file's owner: that locks
// out a router that the owner runs.
func foreignFileError(file string) error {
	return fmt.Errorf("%s belongs to another user: if that user runs the router, run this command as them, such as with sudo -u; "+
		"if root runs it, change the file's owner to root, as the router refuses the file too", file)
}

// ownAddress returns the address of the router with the config c, at which the
// routers in system.dashboard_for open the dashboard, from its identity in p or,
// if it is set, in identityFile. If there are none, it returns no address and
// reads no private key.
func ownAddress(c *config.Config, p paths, identityFile string) (netip.Addr, error) {
	if len(c.DashboardFor) == 0 {
		return netip.Addr{}, nil
	}
	identity, err := storage.LoadIdentity(c, p.configDir, identityFile)
	switch {
	case errors.Is(err, storage.ErrForeignKeyFile):
		return netip.Addr{}, foreignFileError("the router's identity file")
	case err != nil:
		return netip.Addr{}, fmt.Errorf("find the address of the router, at which others open the dashboard, with the same --dir, --config-dir, --config and --identity flags as the router: %w", err)
	}
	return identity.IP, nil
}

// loadLogin returns the login of the router with the config c, whose state
// directory p selects, or nil if the dashboard needs none. It fails if the router
// does not run: another user's program could listen at the address of the dashboard
// then, and would get the login.
func loadLogin(c *config.Config, p paths) (*httpapi.Login, error) {
	switch {
	case !c.DashboardOnDevice() && len(c.DashboardFor) == 0:
		return nil, errors.New("this router has no dashboard, as system.disable_tun turns it off: set system.api_listen, such as to 127.0.0.1:8080, " +
			"or system.dashboard_for to the routers that may open it")
	case !c.DashboardNeedsLogin():
		return nil, nil //nolint:nilnil // No login is no error.
	}

	stateDir, err := p.stateDirOf(c.System.StatePath)
	if err != nil {
		return nil, err
	}
	key, err := storage.ReadDashboardKey(stateDir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("%w: start the router first, or restart it if it runs without the login, and use the same --dir, --config-dir, --state-dir or --config flags", err)
	case errors.Is(err, fs.ErrPermission):
		return nil, fmt.Errorf("%w: run this command as the user who runs the router, or as root", err)
	case err != nil:
		return nil, fmt.Errorf("%w: restart the router, which makes a new one", err)
	}
	defer clear(key) // The login has a copy.
	runs, err := routerRuns(stateDir)
	switch {
	case err != nil:
		return nil, fmt.Errorf("check if the router runs: %w", err)
	case !runs:
		return nil, fmt.Errorf("no router runs on the state directory %s, so another program could get the login: start the router first, or use the same --dir, --config-dir, --state-dir or --config flags", stateDir)
	}
	return httpapi.NewLogin(key)
}

// printDefault prints the URL that the dashboard has by default, for who cannot
// read the config at configFile. It says nothing about the router's settings,
// which can be others.
func printDefault(out io.Writer, configFile string) error {
	_, err := fmt.Fprintf(out, "%s\n\nThis is the default address, as the router's config could not be read at %s. "+
		"If the dashboard does not open there, or asks for a login, run this command as the user who runs the router, or as root, "+
		"with the router's --dir, --config-dir, --state-dir or --config flags.\n", httpapi.URL(&config.Config{}, netip.Addr{}), configFile)
	return err
}

// defaultPageError adds to the error err of a page that the address was a guess,
// if nothing answered there and the config at configFile is not known. It returns
// every other error, and nil, as it is.
func defaultPageError(err error, known bool, configFile string) error {
	if known || !errors.Is(err, errNoAnswer) {
		return err
	}
	return fmt.Errorf("%w; this was the default address, as the router's config could not be read at %s: "+
		"run this command as the user who runs the router, or as root", err, configFile)
}

// printLogin prints how to open the dashboard of a router with the config c and
// the address own, see ownAddress: a URL, and with a login also a code, or only
// one of them for a script. Without a login, it fails for a code.
func printLogin(out io.Writer, c *config.Config, own netip.Addr, login *httpapi.Login, codeOnly, urlOnly bool) error {
	base, remote := httpapi.URL(c, own), ""
	if own.IsValid() {
		remote = httpapi.RemoteURL(own)
	}
	if login == nil {
		if codeOnly {
			return errors.New("the dashboard needs no code: to log in with one, such as through an SSH tunnel, set system.dashboard_login to true in the config and restart the router")
		}
		hint := ""
		switch {
		case urlOnly:
		case c.APIListen.IsValid():
			hint = "\n" + openHint + "\n" + remoteHint(c, remote)
		case len(c.DashboardFor) > 0:
			hint = "\n" + remoteHint(c, remote)
		default:
			hint = "\nIt opens only on this device. To open it from another one, such as through an SSH tunnel, " +
				"set system.dashboard_login to true in the config and restart the router.\n"
		}
		_, err := fmt.Fprint(out, base+"\n"+hint)
		return err
	}

	code, err := login.NewCode()
	if err != nil {
		return err
	}
	url := httpapi.LoginURL(base, code)
	if remote != "" {
		remote = httpapi.LoginURL(remote, code)
	}
	elsewhere := "under another address, such as through an SSH tunnel"
	if !c.DashboardOnDevice() {
		elsewhere = "there"
	}
	switch {
	case codeOnly:
		_, err = fmt.Fprintln(out, code)
	case urlOnly:
		_, err = fmt.Fprintln(out, url)
	default:
		_, err = fmt.Fprintf(out, "Open %s\n\n"+
			"Or open the dashboard %s, and enter this code:\n%s\n\n"+
			"The code works once, within %d minutes.\n%s", url, elsewhere, code, int(httpapi.LoginCodeLifetime.Minutes()), remoteHint(c, remote))
	}
	return err
}

// remoteHint tells which other routers can open the dashboard of a router with
// the config c, and where, or nothing if none can. The URL for them, remote, is
// empty if it is unknown. If the dashboard needs a login, it must log in: the
// users of the other devices would else try the URL for this device, which opens
// their own router there.
func remoteHint(c *config.Config, remote string) string {
	switch {
	case len(c.DashboardFor) == 0:
		return ""
	case !c.DashboardOnDevice():
		return "Only the routers in system.dashboard_for can open it, not this device.\n"
	case remote == "":
		return fmt.Sprintf("The routers in system.dashboard_for open it at port %d of this router's address.\n", config.RemoteDashboardPort)
	default:
		return "The routers in system.dashboard_for open it at " + remote + "\n"
	}
}

// errNoAnswer is returned if nothing answers at the address of the dashboard.
var errNoAnswer = errors.New("the dashboard does not answer")

// maxPage is how many bytes a page may have, which printPage keeps in memory: more
// than any page of a router needs, as another program could answer instead.
const maxPage = 64 << 20

// newDashboardClient returns the client that gets pages. It does not use the
// default transport, which would send the login to the proxy that $HTTP_PROXY
// names.
func newDashboardClient() *http.Client {
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
}

// printPage prints a page of the dashboard at url as text. It fails with an
// error that wraps errNoAnswer if nothing answers there.
func printPage(ctx context.Context, out io.Writer, url, page string, login *httpapi.Login) error {
	ctx, cancel := context.WithTimeout(ctx, dashboardTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+"/"+strings.TrimPrefix(page, "/"), nil)
	if err != nil {
		return fmt.Errorf("page %q: %w", page, err)
	}
	req.Header.Set("Accept", "text/plain")
	if login == nil {
		req.Header.Set(httpapi.ProgramHeader, "1")
	} else {
		err = login.Authorize(req)
		if err != nil {
			return err
		}
	}

	resp, err := newDashboardClient().Do(req)
	if err != nil {
		return fmt.Errorf("get page %s: %w: %w: check that the router runs, and use the same --dir, --config-dir, --state-dir or --config flags", page, errNoAnswer, err)
	}
	defer resp.Body.Close() //nolint:errcheck // Only read.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPage+1))
	if err != nil {
		return fmt.Errorf("get page %s: %w", page, err)
	}
	if len(body) > maxPage {
		return fmt.Errorf("get page %s: it has more than %d bytes: check that it is the router that answers there", page, maxPage)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		if login == nil {
			return fmt.Errorf("get page %s: the router asks for a login: run this command as the user who runs the router, or as root, with the same --dir, --config-dir, --state-dir or --config flags, and restart the router if its config changed", page)
		}
		return fmt.Errorf("get page %s: the router refused the login: use the same --dir, --config-dir, --state-dir or --config flags as the router, and restart it if its config or state directory changed", page)
	default:
		return fmt.Errorf("get page %s: %s: use overview, discover, table, mappings, routers or info", page, cleanLogText(resp.Status))
	}

	// Pages hold text from other routers, such as the descriptions of their
	// services, which must not control the terminal.
	for line := range strings.Lines(string(body)) {
		_, err = fmt.Fprintln(out, cleanLogText(strings.TrimRight(line, "\r\n")))
		if err != nil {
			return err
		}
	}
	return nil
}

// announceDashboard tells the user who starts the router with the config c and
// the address own how to open the dashboard of its API, if it has one: on out if
// that is a terminal, else in the log. Only a terminal gets a URL that logs in, as
// others may read a log.
func announceDashboard(out io.Writer, log *slog.Logger, c *config.Config, own netip.Addr, api *httpapi.API, terminal bool) {
	switch {
	case api == nil:
		return
	case !terminal && c.DashboardNeedsLogin():
		log.Info("to open the dashboard, run `mycoria dashboard` with the same --dir, --config-dir, --state-dir, --config or --identity flags")
		return
	case !terminal:
		switch {
		case c.APIListen.IsValid():
			log.Info(openHint, "url", httpapi.URL(c, own))
		case c.DashboardOnDevice():
			log.Info("the dashboard is open to this device", "url", httpapi.URL(c, own))
		}
		if len(c.DashboardFor) > 0 {
			log.Info("the dashboard is open to the routers in system.dashboard_for", "url", httpapi.RemoteURL(own))
		}
		return
	}

	url, err := api.LoginURL(httpapi.URL(c, own))
	if err != nil {
		log.Error("failed to make a URL for the dashboard", "err", err)
		return
	}
	remote, err := api.LoginURL(httpapi.RemoteURL(own))
	if err != nil {
		log.Error("failed to make a URL of the dashboard for other routers", "err", err)
		return
	}
	hint := ""
	switch {
	case c.DashboardNeedsLogin():
		hint = "For a new link, run `mycoria dashboard` with the same flags.\n"
	case c.APIListen.IsValid():
		hint = openHint + "\n"
	}
	hint += remoteHint(c, remote)
	_, _ = fmt.Fprintf(out, "\nOpen the dashboard: %s\n%s\n", url, hint) // CLI output.
}
