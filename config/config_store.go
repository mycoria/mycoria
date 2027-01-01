package config

import (
	"github.com/mitchellh/copystructure"

	"github.com/mycoria/mycoria/m"
)

// Store holds all configuration in a storable format. It also reads the names
// that settings had in v0.6.2, see oldNames, but writes only those here. Decode
// it with encoding/json or go.yaml.in/yaml/v3: another library for YAML may
// ignore the old names without an error, or fail.
type Store struct {
	Router Router `json:"router,omitempty" yaml:"router,omitempty"`
	System System `json:"system,omitempty" yaml:"system,omitempty"`

	ServiceConfigs []ServiceConfig   `json:"services,omitempty" yaml:"services,omitempty"`
	FriendConfigs  []FriendConfig    `json:"friends,omitempty"  yaml:"friends,omitempty"`
	ResolveConfig  map[string]string `json:"resolve,omitempty"  yaml:"resolve,omitempty"`
}

// Router defines all configuration regarding the overlay network itself.
type Router struct { //nolint:maligned
	// Address is the router's identity, held in the config in place of an
	// identity file, as for a deployment that writes one file: it counts as
	// an identity of its suite, see storage.LoadIdentity. As it holds the
	// router's private key, storage.LoadConfig refuses a config with it that
	// its group or others have access to, on systems other than Windows,
	// unless it is a secret that Kubernetes mounts, or Docker under
	// /run/secrets, on a tmpfs on Linux, which its group and others may read
	// but not write.
	Address m.AddressStorage `json:"address,omitempty" yaml:"address,omitempty"`

	// Suite selects the router's own identity: the one of the suite, from
	// the file identity-<suite in lower case>.json in the config directory,
	// which `mycoria config generate --suite <suite>` writes, or from
	// Address. If it is not set, the router uses the only identity among
	// them. The --identity flag names an identity file instead.
	Suite string `json:"suite,omitempty" yaml:"suite,omitempty"`

	// Universe holds the "universe" the router is in.
	Universe       string `json:"universe,omitempty"       yaml:"universe,omitempty"`
	UniverseSecret string `json:"universe_secret,omitempty" yaml:"universe_secret,omitempty"`

	// Isolate constrains outgoing traffic to friends: the connections that
	// local programs open to other routers, except those on a service's port
	// that the services' policy lets the other router open, and those on
	// RemoteDashboardPort to the routers in System.DashboardFor, as the answers
	// of the dashboard come from that port. Known limits for
	// a service of a protocol without ports, such as ICMPv6, that routers
	// that are not friends may use, as the routers in System.DashboardFor may:
	// once such a router sent a packet of the protocol, also after a local
	// program's packet to it was refused, local programs can send it to that
	// router for as long as packets flow in either direction; and while the
	// router keeps as many entries of connections that other routers may open
	// as it allows, it drops its replies to such packets.
	Isolate bool `json:"isolate,omitempty" yaml:"isolate,omitempty"`

	// Listen holds the peering URLs to listen on.
	// URLs must have an IP address as host.
	Listen []string `json:"listen,omitempty" yaml:"listen,omitempty"`

	// IANA holds a list of domains or IPs assigne by IANA through which the router can be reached.
	IANA []string `json:"iana,omitempty" yaml:"iana,omitempty"`

	// Connect holds the peering URLs the router
	// tries to always hold a connection to.
	Connect []string `json:"connect,omitempty" yaml:"connect,omitempty"`

	// AutoConnect specifies whether the router should automatically peer with
	// other routers (based on live usage data) to improve network flow.
	AutoConnect bool `json:"auto_connect,omitempty" yaml:"auto_connect,omitempty"`

	// MinAutoConnect specifies the minimum amount of connections that the router
	// should automatically connect to in order to improve network flow.
	// Enables AutoConnect if defined.
	// Minimum is 1, Defaults to 2.
	MinAutoConnect int `json:"min_auto_connect,omitempty" yaml:"min_auto_connect,omitempty"`

	// Bootstrap holds peering URLs that the router uses to bootstrap to the network.
	Bootstrap []string `json:"bootstrap,omitempty" yaml:"bootstrap,omitempty"`

	// Stub runs the router in stub mode. It will not relay router announcements
	// and will appear as a dead end to other routers.
	// Forces the router to announce itself as a stub router.
	// Hint: Routers with only one peer or only lite mode peers automatically
	// announce themselves as stub routers.
	Stub bool `json:"stub,omitempty" yaml:"stub,omitempty"`

	// Lite runs the router in lite mode. It will attempt to reduce any
	// non-essential activity and traffic.
	// Behavior will slightly change over time and also depends on other routers
	// playing along - do not use for workarounds.
	Lite bool `json:"lite,omitempty" yaml:"lite,omitempty"`

	// EncryptionSuites lists the suites with which the router sets up
	// encryption with other routers, by preference: it offers a key exchange
	// of each, and a router that answers one picks the first of its own list
	// that is offered. "SolidV1" is post-quantum, "LiteV1" is post-quantum and
	// suits light devices, and "ClassicV1" is the classic suite, which is not.
	// It is SolidV1, LiteV1, ClassicV1 if not set. A router whose list shares
	// no suite with another's cannot set up encryption with it: peering with
	// it fails, and its hellos get no response, so that traffic to it is
	// dropped.
	EncryptionSuites []string `json:"encryption_suites,omitempty" yaml:"encryption_suites,omitempty"`

	// IdentitySuites lists the suites of other routers' identities that the
	// router accepts: it refuses routers whose identity is of another suite,
	// and forgets them at startup. The router's own identity need not be of
	// one of them. It is every supported suite if not set.
	IdentitySuites []string `json:"identity_suites,omitempty" yaml:"identity_suites,omitempty"`

	// NetworkSize is how many routers the router keeps state of, in memory
	// and in the state file: set it to at least the number of routers in the
	// network. When it is reached, the router forgets the routers that matter
	// least, and refuses new ones while all are recent. It is 10,000 if not
	// set.
	NetworkSize int `json:"network_size,omitempty" yaml:"network_size,omitempty"`
}

// FriendConfig is a trusted router in the network.
type FriendConfig struct {
	Name string `json:"name,omitempty" yaml:"name,omitempty"`
	IP   string `json:"ip,omitempty"   yaml:"ip,omitempty"`
}

// ServiceConfig defines an endpoint other routers can send traffic to.
// Services may use the same protocol and port, such as several websites on one
// web server, if their access control settings are the same.
type ServiceConfig struct { //nolint:maligned
	Name        string `json:"name,omitempty"        yaml:"name,omitempty"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
	Domain      string `json:"domain,omitempty"      yaml:"domain,omitempty"`
	URL         string `json:"url,omitempty"         yaml:"url,omitempty"`

	// Access Control
	Public  bool     `json:"public,omitempty"  yaml:"public,omitempty"`
	Friends bool     `json:"friends,omitempty" yaml:"friends,omitempty"`
	For     []string `json:"for,omitempty"     yaml:"for,omitempty"`

	Advertise bool `json:"advertise,omitempty" yaml:"advertise,omitempty"`
}

// System defines all configuration regarding the system.
type System struct { //nolint:maligned
	TunName    string `json:"tun_name,omitempty"    yaml:"tun_name,omitempty"`
	TunMTU     int    `json:"tun_mtu,omitempty"     yaml:"tun_mtu,omitempty"`
	DisableTun bool   `json:"disable_tun,omitempty" yaml:"disable_tun,omitempty"`

	APIListen string `json:"api_listen,omitempty" yaml:"api_listen,omitempty"`
	// DashboardLogin makes the dashboard and the API ask for a login, with a
	// code from `mycoria dashboard`, and then answer under every name and
	// address, such as through an SSH tunnel. Without the login, they serve
	// everyone who can reach the address that they listen on, but only under
	// their own names and, with APIListen, IP addresses and localhost; and the
	// routers in DashboardFor.
	//
	// If it is not set, only APIListen turns the login on: the default address
	// exists on the router's device alone, but others may reach that one. See
	// Config.DashboardNeedsLogin.
	DashboardLogin *bool `json:"dashboard_login,omitempty" yaml:"dashboard_login,omitempty"`
	// DashboardFor lists the other routers that may open the dashboard and the
	// API, at this router's address and RemoteDashboardPort: names of friends, or
	// addresses. Every user and program on their devices then may, unless
	// DashboardLogin asks for a login too. It works without a TUN device. With
	// one, whose system answers, they may also ping this router, whatever the
	// services say.
	DashboardFor []string `json:"dashboard_for,omitempty" yaml:"dashboard_for,omitempty"`
	// StatePath is the file in which the router keeps its state: state.json
	// in the state directory (--state-dir), which storage.UseStateDir sets. What
	// the user saves in the dashboard is in saved.json next to it.
	// The setting system.state_path is deprecated: it sets the state
	// directory to its folder, cannot be set together with --state-dir or
	// --dir, and must name a file called state.json.
	StatePath string `json:"state_path,omitempty" yaml:"state_path,omitempty"`

	DisableChromiumWorkaround bool `json:"disable_chromium_workaround,omitempty" yaml:"disable_chromium_workaround,omitempty"`
}

// Clone returns a full copy the store.
func (s Store) Clone() (Store, error) {
	copied, err := copystructure.Copy(s)
	if err != nil {
		return Store{}, err
	}
	return copied.(Store), nil //nolint:forcetypeassert
}
