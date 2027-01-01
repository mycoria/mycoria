package mycoria

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"path/filepath"
	"strings"

	"github.com/mycoria/mycoria/api/dns"
	"github.com/mycoria/mycoria/api/httpapi"
	"github.com/mycoria/mycoria/api/netstack"
	"github.com/mycoria/mycoria/config"
	configstorage "github.com/mycoria/mycoria/config/storage"
	"github.com/mycoria/mycoria/dashboard"
	"github.com/mycoria/mycoria/frame"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/mgr"
	"github.com/mycoria/mycoria/peering"
	"github.com/mycoria/mycoria/router"
	"github.com/mycoria/mycoria/state"
	"github.com/mycoria/mycoria/storage"
	"github.com/mycoria/mycoria/switchr"
	"github.com/mycoria/mycoria/tun"
)

// Instance is an instance of a mycoria router.
type Instance struct {
	*mgr.Group

	version      string
	config       *config.Config
	identity     *m.Address
	frameBuilder *frame.Builder

	storage   storage.Storage
	state     *state.State
	tunDevice *tun.Device
	netstack  *netstack.NetStack
	// dashboardStack serves the dashboard to other routers.
	dashboardStack *netstack.NetStack
	api            *httpapi.API
	dns            *dns.Server

	peering *peering.Peering
	switchr *switchr.Switch
	router  *router.Router
}

// New returns a new mycoria router instance with the identity, see
// LoadIdentity in config/storage.
func New(version string, c *config.Config, identity *m.Address) (*Instance, error) {
	var err error

	// Create instance to pass it to modules.
	instance := &Instance{
		version:  version,
		config:   c,
		identity: identity,
	}

	// Create frame builder.
	instance.frameBuilder = frame.NewFrameBuilder()
	instance.frameBuilder.SetFrameMargins(peering.FrameOffset, peering.FrameOverhead)

	// Load storage and create state manager.
	switch {
	case c.System.StatePath == "":
		instance.storage = storage.NewMemStorage()
	case strings.HasSuffix(c.System.StatePath, ".json"):
		var err error
		instance.storage, err = storage.NewJSONFileStorage(c.System.StatePath)
		if err != nil {
			return nil, fmt.Errorf("load state: %w: %s", err, stateHint(c.System.StatePath, err))
		}
	default:
		return nil, errors.New("unknown state file type")
	}
	instance.state = state.New(instance, instance.storage)

	// Listen for API, if custom.
	var apiListener net.Listener
	if c.APIListen.IsValid() {
		slog.Info("creating custom listener")
		apiListener, err = net.Listen("tcp", c.APIListen.String())
		if err != nil {
			return nil, fmt.Errorf("listen on %s for API: %w: set system.api_listen to a free port of an address of this host, "+
				"of 1024 or above unless the router runs as root, or stop the program that uses it", c.APIListen, err)
		}
	}

	// Create tun device, netstack, listeners and DNS server.
	if !c.System.DisableTun {
		slog.Info("creating tun device")

		// Create tunnel interface and add router IP.
		instance.tunDevice, err = tun.Create(instance)
		if err != nil {
			return nil, fmt.Errorf("create tun device: %w: %s", err, tunHint)
		}

		// Create internal network stack.
		instance.netstack, err = netstack.New(instance, config.DefaultAPIAddress, instance.tunDevice)
		if err != nil {
			return nil, fmt.Errorf("create local API netstack: %w", err)
		}

		// Create API listener, if needed.
		if apiListener == nil {
			apiListener, err = instance.netstack.ListenTCP(80)
			if err != nil {
				return nil, fmt.Errorf("listen on API netstack: %w", err)
			}
		}

		// Create DNS server.
		packetConn, err := instance.netstack.ListenUDP(53)
		if err != nil {
			return nil, fmt.Errorf("listen on API netstack: %w", err)
		}
		instance.dns, err = dns.New(instance, packetConn, instance.storage)
		if err != nil {
			return nil, fmt.Errorf("create DNS server: %w", err)
		}
	}

	// Listen for the routers that may open the dashboard, at this router's address.
	// They get a network stack of their own, not the host's: so the port is open to
	// nobody else, and no packet of another router gets into the stack that serves
	// this device.
	var remoteListener net.Listener
	if len(c.DashboardFor) > 0 {
		instance.dashboardStack, err = netstack.New(instance, identity.IP, nil)
		if err != nil {
			return nil, fmt.Errorf("create netstack for the dashboard: %w", err)
		}
		remoteListener, err = instance.dashboardStack.ListenTCPForRouters(config.RemoteDashboardPort)
		if err != nil {
			return nil, fmt.Errorf("listen for the routers in system.dashboard_for: %w", err)
		}
	}

	// Create API server and dashboard, if there is a listener.
	var dash *dashboard.Dashboard
	if apiListener != nil || remoteListener != nil {
		slog.Info("creating api and dashboard")

		// Load the key of the login, if the config asks for one. Without a state
		// directory, as for a library user, the API makes its own; see
		// httpapi.API.LoginURL.
		var loginKey []byte
		if c.System.StatePath != "" && c.DashboardNeedsLogin() {
			loginKey, err = configstorage.DashboardKey(filepath.Dir(c.System.StatePath))
			if err != nil {
				// Not fatal, as the router works without the dashboard.
				slog.Warn("`mycoria dashboard` cannot log in to the dashboard: let the router write to its state directory", "err", err)
			}
		}

		// Create API server.
		instance.api, err = httpapi.New(instance, apiListener, loginKey)
		clear(loginKey) // The API has a copy.
		if err != nil {
			return nil, fmt.Errorf("create local http API: %w", err)
		}
		if remoteListener != nil {
			instance.api.ServeRemote(remoteListener)
		}
		// Create dashboard.
		dash, err = dashboard.New(instance)
		if err != nil {
			return nil, fmt.Errorf("create dashboard: %w", err)
		}
	}

	// Create router.
	instance.router, err = router.New(instance, router.Config{})
	if err != nil {
		return nil, fmt.Errorf("create router: %w", err)
	}

	// Create switch.
	instance.switchr = switchr.New(instance, instance.router.Input())

	// Create peering.
	instance.peering = peering.New(instance, instance.switchr.Input())

	// Add protocols.
	instance.peering.AddProtocol("tcp", peering.ProtocolTCP)

	// Add all modules to instance group.
	instance.Group = mgr.NewGroup(
		instance.storage,

		instance.state,
		instance.tunDevice,
		instance.netstack,
		instance.dashboardStack,
		instance.api,
		instance.dns,

		instance.peering,
		instance.switchr,
		instance.router,

		dash,
	)

	return instance, nil
}

// stateHint returns the hint for a state file at path that does not load, or for
// the file with what the user saves next to it, with the error err. Only a file
// that does not parse gets the hint to move it away, as that loses what it holds.
func stateHint(path string, err error) string {
	dir := filepath.Dir(path)
	saved := filepath.Join(dir, storage.SavedFileName)
	switch {
	case errors.Is(err, storage.ErrSavedFile) && errors.Is(err, storage.ErrNotWritable):
		return "the router moves the domain mappings of " + path + " there: let the user who runs the router create files in " + dir +
			", and check that its disk is not full"
	case errors.Is(err, storage.ErrSavedFile) && errors.Is(err, fs.ErrPermission):
		return configstorage.AccessHint(saved, "u+r")
	case errors.Is(err, storage.ErrSavedFile):
		return "repair " + saved + ", or move it away to start without what you saved in the dashboard, such as domain mappings"
	case errors.Is(err, storage.ErrNotWritable):
		// Also on a read-only file system, whose error is not
		// fs.ErrPermission, and for a read-only file of the router's user.
		target, err := filepath.EvalSymlinks(path)
		if err == nil {
			dir = filepath.Dir(target) // The router replaces the file that a link points to.
		}
		return "the router replaces " + path + " when it starts and stops: make it writable for the user who runs the router, " +
			"such as with chmod u+w or chown, or on Windows by clearing its read-only attribute or giving that user write access in its security settings, " +
			"let that user create files in " + dir + ", and if the file is mounted by itself, such as into a container, mount that directory instead"
	case errors.Is(err, fs.ErrPermission):
		return configstorage.AccessHint(path, "u+rw") // Stop writes it back.
	default:
		return "repair " + path + ", or move it away to start with an empty state, which loses the domain mappings in it if an older release wrote it"
	}
}

// tunHint is the hint for a TUN device that cannot be created. It names every
// cause, as the TUN library does not wrap the error of a missing
// /dev/net/tun.
const tunHint = "creating a TUN device needs root, such as with sudo on macOS (Administrator on Windows), " +
	"or on Linux the capability CAP_NET_ADMIN and the device /dev/net/tun, which a container must be given; " +
	"if another router on this host uses the device's name, set system.tun_name to another one; " +
	"a router that only forwards for others can set system.disable_tun instead"

// Version returns the version.
func (i *Instance) Version() string {
	return i.version
}

// Config returns the config.
func (i *Instance) Config() *config.Config {
	return i.config
}

// Identity returns the identity.
func (i *Instance) Identity() *m.Address {
	return i.identity
}

// FrameBuilder returns the frame builder.
func (i *Instance) FrameBuilder() *frame.Builder {
	return i.frameBuilder
}

/////

// Storage returns the storage.
func (i *Instance) Storage() storage.Storage {
	return i.storage
}

// State returns the state manager.
func (i *Instance) State() *state.State {
	return i.state
}

// TunDevice returns the tun device.
func (i *Instance) TunDevice() *tun.Device {
	return i.tunDevice
}

// NetStack returns the local API netstack.
func (i *Instance) NetStack() *netstack.NetStack {
	return i.netstack
}

// DashboardStack returns the netstack that serves the dashboard to other routers,
// or nil if system.dashboard_for names none.
func (i *Instance) DashboardStack() *netstack.NetStack {
	return i.dashboardStack
}

// API returns the local http API.
func (i *Instance) API() *httpapi.API {
	return i.api
}

// DNS returns the local DNS server.
func (i *Instance) DNS() *dns.Server {
	return i.dns
}

/////

// Peering returns the peering manager.
func (i *Instance) Peering() *peering.Peering {
	return i.peering
}

// Switch returns the switch.
func (i *Instance) Switch() *switchr.Switch {
	return i.switchr
}

// Router returns the router.
func (i *Instance) Router() *router.Router {
	return i.router
}

// RoutingTable returns the routing table.
func (i *Instance) RoutingTable() *m.RoutingTable {
	return i.router.Table()
}
