package config

import "net/netip"

// DefaultPortNumber is the default port number used by Mycoria.
const DefaultPortNumber = 47369 // M(1+3), Y(2+5), C(3), O(1+5), R(1+8); 0xB909

// DefaultNetworkSize is the default of router.network_size.
const DefaultNetworkSize = 10_000

// DefaultAPIAddress is the default local API address used by Mycoria.
var DefaultAPIAddress = netip.MustParseAddr("fd00::b909")

// RemoteDashboardPort is the TCP port of the router's address at which the
// routers in system.dashboard_for open its dashboard. It is no port that a web
// server commonly uses, so that it leaves those to the services of the host.
const RemoteDashboardPort = 909

const (
	// DashboardDomain is the main domain of the dashboard.
	DashboardDomain = "router.myco"
	// OpenDomain is the domain of the page that opens a .myco domain for a
	// router, as http://open.myco/<domain>/<router>/. It serves nothing else.
	OpenDomain = "open.myco"
)

// DefaultAPIDomains are the domains of DefaultAPIAddress: the DNS server
// resolves them to it, and the HTTP API answers to them.
var DefaultAPIDomains = []string{DashboardDomain, OpenDomain}

// DefaultTLD is the default TLD that Mycoria uses.
var DefaultTLD = "myco"

// DefaultDotTLD is the default TLD that Mycoria uses, but with a dot prefix.
var DefaultDotTLD = ".myco"

// DefaultTLDBetweenDots is the default TLD that Mycoria uses, but between dots.
var DefaultTLDBetweenDots = ".myco."
