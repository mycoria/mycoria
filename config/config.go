// Package config holds the router's settings: Store, as a config file holds
// them, and Config, which Store.Parse checks and derives from them. Reading
// and writing config and identity files is in config/storage, so that a
// program that uses Mycoria as a library sets up a Config without files.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/idna"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/m"
)

// Config holds initialized configuration.
type Config struct {
	Store

	APIListen netip.AddrPort
	// DashboardFor holds the addresses of the routers in system.dashboard_for.
	DashboardFor []netip.Addr

	Friends       []Friend
	FriendsByName map[string]Friend
	FriendsByIP   map[netip.Addr]Friend

	Services []Service
	Resolve  map[string]netip.Addr

	inPolicy map[string]map[netip.Addr]struct{}

	tunMTU atomic.Int32

	devMode atomic.Bool
	started time.Time
}

// Friend is a trusted router in the network.
type Friend struct {
	Name string
	IP   netip.Addr
}

// Service defines an endpoint other routers can send traffic to.
type Service struct { //nolint:maligned
	Name        string
	Description string
	Domain      string
	URL         string

	Public  bool
	Friends bool
	For     []netip.Addr

	Advertise bool
}

// sameAccess returns whether both services have the same access settings:
// public, friends and "for". The "for" lists are compared as sets of IPs, so
// neither their order matters nor whether they name a friend or its IP.
func (s Service) sameAccess(other Service) bool {
	sorted := func(ips []netip.Addr) []netip.Addr {
		return slices.Compact(slices.SortedFunc(slices.Values(ips), netip.Addr.Compare))
	}
	return s.Public == other.Public && s.Friends == other.Friends &&
		slices.Equal(sorted(s.For), sorted(other.For))
}

var (
	tunNameRegex = regexp.MustCompile(`^[A-z0-9]+$`)
	domainRegex  = regexp.MustCompile(
		`^` + // match beginning
			`(` + // start subdomain group
			`(xn--)?` + // idn prefix
			`[a-z0-9_-]{1,63}` + // main chunk
			`\.` + // ending with a dot
			`)*` + // end subdomain group, allow any number of subdomains
			`(xn--)?` + // TLD idn prefix
			`[a-z0-9_-]{1,63}` + // TLD main chunk with at least one character
			`$`, // match end
	)
)

// Parse parses a config definition and return an initialized config.
func (s Store) Parse() (*Config, error) {
	return s.parse(false)
}

// MakeTestConfig parses and returns the given config store with loosened checks.
// If anything fails, it panics.
func MakeTestConfig(s Store) *Config {
	c, err := s.parse(true)
	if err != nil {
		panic("test config invalid: " + err.Error())
	}
	return c
}

func (s Store) parse(test bool) (*Config, error) { //nolint:maintidx // Function has sections.
	c := &Config{
		Store:    s,
		inPolicy: make(map[string]map[netip.Addr]struct{}),
		started:  time.Now(),
	}
	c.SetTunMTU(DefaultTunMTU)

	// Basic field checks.
	if c.System.TunName != "" &&
		!tunNameRegex.MatchString(c.System.TunName) {
		return nil, fmt.Errorf("system.tun_name %q is invalid - it may only contain A-z and 0-9", c.System.TunName)
	}
	if c.System.TunMTU != 0 {
		if c.System.TunMTU < MinTunMTU || c.System.TunMTU > MaxTunMTU {
			return nil, fmt.Errorf("system.tun_mtu %d is invalid - it must be from %d to %d", c.System.TunMTU, MinTunMTU, MaxTunMTU)
		}
		c.SetTunMTU(c.System.TunMTU)
	}
	err := checkSuites("router.encryption_suites", c.Router.EncryptionSuites)
	if err != nil {
		return nil, err
	}
	err = checkSuites("router.identity_suites", c.Router.IdentitySuites)
	if err != nil {
		return nil, err
	}
	if c.Router.Suite != "" {
		_, ok := m.GetSuite(c.Router.Suite)
		if !ok {
			return nil, fmt.Errorf("router.suite: %q is not supported - use one of: %s", c.Router.Suite, strings.Join(m.SuiteNames(), ", "))
		}
	}
	switch c.Router.Relay {
	case "", RelayAll, RelayFriends:
	default:
		return nil, fmt.Errorf("router.relay: %q is not supported - use one of: %s, %s", c.Router.Relay, RelayAll, RelayFriends)
	}
	if c.Router.NetworkSize < 0 {
		return nil, errors.New("router.network_size must not be negative")
	}
	if !test && c.System.StatePath != "" && !filepath.IsAbs(c.System.StatePath) {
		return nil, errors.New("system.state_path must be an absolute path")
	}
	if c.System.APIListen != "" {
		var err error
		c.APIListen, err = netip.ParseAddrPort(c.System.APIListen)
		if err != nil {
			return nil, errors.New("system.api_listen ist not a valid IP and port")
		}
	}

	// Check if there is any way to connect.
	if !test {
		if len(c.Router.Listen) == 0 && len(c.Router.Connect) == 0 && len(c.Router.Bootstrap) == 0 {
			return nil, errors.New(
				`router has no way to connect or accept connections and will die forever alone
Configure at least one of these settings:
- router.listen
- router.connect
- router.bootstrap`)
		}
	}

	// Check peering URLs.
	for i, peeringURL := range c.Router.Listen {
		if _, err := m.ParsePeeringURL(peeringURL); err != nil {
			return nil, fmt.Errorf("router.listen.#%d is invalid: %w", i+1, err)
		}
	}
	for i, peeringURL := range c.Router.Connect {
		if _, err := m.ParsePeeringURL(peeringURL); err != nil {
			return nil, fmt.Errorf("router.connect.#%d is invalid: %w", i+1, err)
		}
	}
	for i, peeringURL := range c.Router.Bootstrap {
		if _, err := m.ParsePeeringURL(peeringURL); err != nil {
			return nil, fmt.Errorf("router.bootstrap.#%d is invalid: %w", i+1, err)
		}
	}

	// Parse friends.
	c.Friends = make([]Friend, 0, len(c.FriendConfigs))
	c.FriendsByName = make(map[string]Friend, len(c.FriendConfigs))
	c.FriendsByIP = make(map[netip.Addr]Friend, len(c.FriendConfigs))
	for i, friendConfig := range c.FriendConfigs {
		ip, err := netip.ParseAddr(friendConfig.IP)
		if err != nil {
			return nil, fmt.Errorf("IP address of friend %s (#%d) is invalid: %w", friendConfig.Name, i+1, err)
		}
		switch m.GetAddressType(ip) { //nolint:exhaustive
		case m.TypeGeoMarked,
			m.TypeRoaming,
			m.TypeOrganization,
			m.TypeAnycast,
			m.TypeExperiment:
			// Address in accepted range.
		default:
			return nil, fmt.Errorf("IP address of friend %s (#%d) is invalid: must be in acceptable routable range", friendConfig.Name, i+1)
		}

		friend := Friend{
			Name: friendConfig.Name,
			IP:   ip,
		}
		c.Friends = append(c.Friends, friend)
		c.FriendsByName[friend.Name] = friend
		c.FriendsByIP[friend.IP] = friend
	}

	// Parse services.
	c.Services = make([]Service, 0, len(c.ServiceConfigs))
	firstByPolicyKey := make(map[string]int) // Index of the first service on each protocol and port.
	for i, svc := range c.ServiceConfigs {
		// Check if a name is defined.
		if svc.Name == "" {
			return nil, fmt.Errorf(`service #%d has no name`, i+1)
		}

		// Check if anyone is allowed to access.
		if !svc.Public && !svc.Friends && len(svc.For) == 0 {
			return nil, fmt.Errorf(`service %s (#%d): nobody is allowed to access service`, svc.Name, i+1)
		}

		// Make list of allowed IPs.
		forIPs := make([]netip.Addr, 0, len(svc.For))
		for j, forIP := range svc.For {
			// Check if entry is friend name.
			friend, ok := c.FriendsByName[forIP]
			if ok {
				forIPs = append(forIPs, friend.IP)
				continue
			}

			// Check if entry is IP.
			ip, err := netip.ParseAddr(forIP)
			if err != nil {
				return nil, fmt.Errorf(`service %s (#%d): "for" entry #%d is neither friend name nor IP: %w`, svc.Name, i+1, j+1, err)
			}
			// Check if IP is in scope.
			if !m.RoutingAddressPrefix.Contains(ip) {
				return nil, fmt.Errorf(`service %s (#%d): "for" entry #%d IP is not a valid mycoria address`, svc.Name, i+1, j+1)
			}
			forIPs = append(forIPs, ip)
		}

		// Parse service URL to get policy key and domain.
		svcDomain := svc.Domain
		policyKeys, domain, err := getInfoFromURL(svc.URL)
		if err != nil {
			return nil, fmt.Errorf(`service %s (#%d): %w`, svc.Name, i+1, err)
		}
		if svcDomain == "" {
			svcDomain = domain
		}
		if svcDomain != "" {
			var valid bool
			svcDomain, valid = CleanDomain(svcDomain)
			if !valid {
				return nil, fmt.Errorf(`service %s (#%d): domain %q is invalid`, svc.Name, i+1, domain)
			}
		}

		// Create and add service.
		service := Service{
			Name:        svc.Name,
			Description: svc.Description,
			Domain:      svcDomain,
			URL:         svc.URL,
			Public:      svc.Public,
			Friends:     svc.Friends,
			For:         forIPs,
			Advertise:   svc.Advertise,
		}
		c.Services = append(c.Services, service)

		// Add service to in policy.
		if service.Public && (service.Friends || len(service.For) > 0) {
			return nil, fmt.Errorf(`service %s (#%d): public service may not also define friends or "for"`, svc.Name, i+1)
		}
		for _, policyKey := range policyKeys {
			// Services may share a protocol and port, such as the websites of
			// one web server. Incoming traffic does not show which of them it
			// is for, so the most open one would open the others too: refuse
			// them unless their access settings are the same. The entries of
			// inPolicy do not tell: that of a public service is nil, and that
			// of a service for friends is empty if there are none, which
			// maps.Equal takes for the same.
			if first, ok := firstByPolicyKey[policyKey]; ok {
				if other := c.Services[first]; !service.sameAccess(other) {
					return nil, fmt.Errorf(
						`service %s (#%d): shares a protocol and port with service %s (#%d), so both must have the same "public", "friends" and "for"`,
						svc.Name, i+1, other.Name, first+1,
					)
				}
				continue
			}
			firstByPolicyKey[policyKey] = i

			if err := c.addInPolicyKey(policyKey, service.Public, service.Friends, service.For); err != nil {
				return nil, fmt.Errorf(`service %s (#%d): create service policy: %w`, svc.Name, i+1, err)
			}
		}
	}

	// Parse who may open the dashboard, after the services, so that the error for
	// a port that both use names this setting.
	for i, entry := range c.System.DashboardFor {
		friend, ok := c.FriendsByName[entry]
		if ok {
			c.DashboardFor = append(c.DashboardFor, friend.IP)
			continue
		}
		ip, err := netip.ParseAddr(entry)
		if err != nil {
			return nil, fmt.Errorf("system.dashboard_for #%d is neither friend name nor IP: %w", i+1, err)
		}
		if !m.RoutingAddressPrefix.Contains(ip) {
			return nil, fmt.Errorf("system.dashboard_for #%d: IP is not a valid mycoria address", i+1)
		}
		c.DashboardFor = append(c.DashboardFor, ip)
	}
	if len(c.DashboardFor) > 0 {
		err := c.addInPolicyKey(makePolicyKey(6, RemoteDashboardPort), false, false, c.DashboardFor)
		if err != nil {
			return nil, fmt.Errorf("system.dashboard_for needs TCP port %d, which a service uses too: give the service another port: %w", RemoteDashboardPort, err)
		}
		c.allowPing(c.DashboardFor)
	}

	// Parse resolving.
	c.Resolve = make(map[string]netip.Addr, len(c.ResolveConfig))
	for domain, ip := range c.ResolveConfig {
		// Check if domain is valid.
		cleaned, valid := CleanDomain(domain)
		if !valid {
			return nil, fmt.Errorf("resolve domain %q is invalid", domain)
		}

		// Check if entry is IP.
		resolveIP, err := netip.ParseAddr(ip)
		if err != nil {
			return nil, fmt.Errorf("resolve domain %q has an invalid IP (%s): %w", domain, ip, err)
		}
		// Check if IP is in scope.
		if !m.RoutingAddressPrefix.Contains(resolveIP) {
			return nil, fmt.Errorf("resolve domain %q has an invalid IP (%s): not a valid mycoria address", domain, ip)
		}

		// Add to resolve map.
		c.Resolve[cleaned] = resolveIP
	}

	return c, nil
}

// CleanDomain cleans the given domain and also returns if it is valid.
func CleanDomain(domain string) (cleaned string, valid bool) {
	// Clean domain.
	domain = strings.ToLower(domain)
	domain = strings.TrimSuffix(domain, ".")

	// Check if domain ends in ".myco".
	if !strings.HasSuffix(domain, DefaultDotTLD) {
		return domain, false
	}

	// Check max length.
	if len(domain) > 256 {
		return domain, false
	}

	// Check domain with regex.
	if !domainRegex.MatchString(domain) {
		// Check if this is an IDN domain.
		punyDomain, err := idna.ToASCII(domain)
		if err == nil && domainRegex.MatchString(punyDomain) {
			domain = punyDomain
		} else {
			return domain, false
		}
	}

	return domain, true
}

func (c *Config) addInPolicyKey(policyKey string, public bool, friends bool, forIPs []netip.Addr) error {
	// Check for existing policy.
	_, ok := c.inPolicy[policyKey]
	if ok {
		return fmt.Errorf("duplicate policy for protocol-port %q detected, please check for duplicate services", policyKey)
	}

	// Check parameters.
	if public && (friends || len(forIPs) > 0) {
		return errors.New(`public policy may not also define friends or "for"`)
	}

	// Add public policy.
	if public {
		c.inPolicy[policyKey] = nil
		return nil
	}

	// Add IP based policy.
	ipPolicy := make(map[netip.Addr]struct{}, len(c.Friends)+len(forIPs))
	if friends {
		for _, friend := range c.Friends {
			ipPolicy[friend.IP] = struct{}{}
		}
	}
	for _, forIP := range forIPs {
		ipPolicy[forIP] = struct{}{}
	}
	c.inPolicy[policyKey] = ipPolicy

	return nil
}

// allowPing lets the routers in ips ping this one, in addition to those that a
// service allows it. As every service of ICMPv6 does, it allows them all of
// ICMPv6, which has no ports to tell a ping from the rest.
func (c *Config) allowPing(ips []netip.Addr) {
	ping := makePolicyKey(58, 0)
	allowed, ok := c.inPolicy[ping]
	if ok && allowed == nil {
		return // A service allows everyone.
	}
	if !ok {
		allowed = make(map[netip.Addr]struct{}, len(ips))
		c.inPolicy[ping] = allowed
	}
	for _, ip := range ips {
		allowed[ip] = struct{}{}
	}
}

// CheckInboundTrafficPolicy checks if the given inbound traffic is allowed.
func (c *Config) CheckInboundTrafficPolicy(protocol uint8, dstPort uint16, src netip.Addr) (allowed bool) {
	// Check protocol/port.
	servicePolicy, ok := c.inPolicy[makePolicyKey(protocol, dstPort)]
	if !ok {
		return false
	}

	// Check if service is public.
	if servicePolicy == nil {
		return true
	}

	// Check for allowed sources.
	_, ok = servicePolicy[src]
	return ok
}

// RelaysForFriendsOnly returns whether the router relays only traffic that a
// friend sends or receives: as router.relay says, or if it is not set, if the
// router is isolated.
func (c *Config) RelaysForFriendsOnly() bool {
	if c.Router.Relay == "" {
		return c.Router.Isolate
	}
	return c.Router.Relay == RelayFriends
}

// AnnouncesAsStubTo returns whether the settings make the router announce
// itself as a stub to the peer, so that the peer does not send it frames for
// routers that it has no route to: with router.stub, and, if this router relays
// only for friends, to a peer that is none, most of whose frames it would
// refuse. To a friend it is no stub: a friend whose only peer it is, such as a
// lite router, which gets no announcements of others, has no other way to them.
// A friend passes that announcement on, so that it is no stub to the routers
// behind the friend either.
func (c *Config) AnnouncesAsStubTo(peer netip.Addr) bool {
	_, isFriend := c.FriendsByIP[peer]
	return c.Router.Stub || (c.RelaysForFriendsOnly() && !isFriend)
}

// RelaysBetween returns whether the router relays traffic between the other
// routers a and b, in either direction: always, or if it relays only for
// friends, if one of them is a friend. This router is none of its own friends,
// so callers ask only about frames that are neither from it nor for it. It is
// safe for concurrent use.
func (c *Config) RelaysBetween(a, b netip.Addr) bool {
	if !c.RelaysForFriendsOnly() {
		return true
	}
	_, aIsFriend := c.FriendsByIP[a]
	_, bIsFriend := c.FriendsByIP[b]
	return aIsFriend || bIsFriend
}

func makePolicyKey(protocol uint8, dstPort uint16) string {
	return strconv.FormatInt(int64(protocol), 10) + "-" + strconv.FormatInt(int64(dstPort), 10)
}

func getInfoFromURL(svcURL string) (policyKeys []string, domain string, err error) {
	u, err := url.Parse(svcURL)
	if err != nil {
		return nil, "", fmt.Errorf("invalid url: %w", err)
	}

	// Extract domain from URL.
	domain = u.Hostname()
	if _, err := netip.ParseAddr(domain); err == nil {
		domain = ""
	}

	// Derive protocols and port from scheme.
	var (
		protocols []uint8
		port      int = -1
	)
	switch u.Scheme {
	case "tcp":
		protocols = []uint8{6}
	case "http":
		protocols = []uint8{6, 17} // TCP + UDP
		port = 80
	case "https":
		protocols = []uint8{6, 17} // TCP + UDP
		port = 443
	case "udp":
		protocols = []uint8{17}
	case "icmp6", "ping6":
		protocols = []uint8{58}
		port = 0
	default:
		return nil, "", fmt.Errorf("unknown or unsupported protocol/scheme: %s", u.Scheme)
	}

	// Parse port from URL.
	if port != 0 {
		uPort := u.Port()
		if uPort != "" {
			uPortNum, err := strconv.ParseUint(uPort, 10, 16)
			if err != nil {
				return nil, "", fmt.Errorf("invalid port: %w", err)
			}
			port = int(uPortNum)
		}
	}

	// Check if port is set.
	if port < 0 {
		return nil, "", errors.New("port required, but not specified")
	}

	policyKeys = make([]string, 0, len(protocols))
	for _, protocol := range protocols {
		policyKeys = append(policyKeys, makePolicyKey(protocol, uint16(port)))
	}

	return policyKeys, domain, nil
}

// GetRouterInfo retruns a new router info derived from config.
func (c *Config) GetRouterInfo() *m.RouterInfo {
	// Create router info.
	info := &m.RouterInfo{
		Listeners: c.Router.Listen,
		IANA:      c.Router.IANA,
	}

	// Collect public services.
	srv := make([]m.RouterService, 0, len(c.Services))
	for _, service := range c.Services {
		if service.Public && service.Advertise {
			srv = append(srv, m.RouterService{
				Name:        service.Name,
				Description: service.Description,
				Domain:      service.Domain,
				URL:         service.URL,
			})
		}
	}

	// Set and return.
	info.PublicServices = srv
	return info
}

// checkSuites checks a list of suites of the setting name: it refuses suites
// that routers do not support, so that a typo fails at startup instead of
// every key exchange; a suite listed twice, which leaves the order of
// preference unclear; and an empty list, which allows no suite. A list that
// is not set is fine: its setting has a default.
func checkSuites(name string, suites []string) error {
	if suites == nil {
		return nil
	}
	if len(suites) == 0 {
		return fmt.Errorf("%s is empty - list at least one of: %s", name, strings.Join(m.SuiteNames(), ", "))
	}
	for i, suite := range suites {
		if _, ok := m.GetSuite(suite); !ok {
			return fmt.Errorf("%s: %q is not supported - use one of: %s", name, suite, strings.Join(m.SuiteNames(), ", "))
		}
		if slices.Contains(suites[:i], suite) {
			return fmt.Errorf("%s: %q is listed twice", name, suite)
		}
	}
	return nil
}

// EncryptionSuites returns the suites with which the router sets up encryption
// with other routers, by preference: router.encryption_suites, or
// m.DefaultEncryptionSuites if it is not set. The caller may change the
// returned slice.
func (c *Config) EncryptionSuites() []string {
	if c.Router.EncryptionSuites == nil {
		return m.DefaultEncryptionSuites()
	}
	return slices.Clone(c.Router.EncryptionSuites)
}

// AcceptsIdentity returns whether the router accepts other routers' identities
// of the key pair type t: whether it is the key pair type of a suite of
// router.identity_suites, or of any supported suite if that is not set.
func (c *Config) AcceptsIdentity(t crop.KeyPairType) bool {
	suite, ok := m.SuiteOfKeyPairType(t)
	if !ok {
		return false
	}
	return c.Router.IdentitySuites == nil || slices.Contains(c.Router.IdentitySuites, suite)
}

// NetworkSize returns how many routers the router keeps state of:
// router.network_size, or DefaultNetworkSize if it is not set.
func (c *Config) NetworkSize() int {
	if c.Router.NetworkSize == 0 {
		return DefaultNetworkSize
	}
	return c.Router.NetworkSize
}

// DashboardNeedsLogin reports whether the dashboard and the API ask for a
// login: as system.dashboard_login says, or if it is not set, with
// system.api_listen, whose address other devices, or other services on
// localhost, may reach.
func (c *Config) DashboardNeedsLogin() bool {
	if c.System.DashboardLogin != nil {
		return *c.System.DashboardLogin
	}
	return c.APIListen.IsValid()
}

// DashboardOnDevice reports whether the device that runs the router can open the
// dashboard: at the router's own address for it, which needs the TUN device, or
// at system.api_listen. The routers in DashboardFor open it elsewhere.
func (c *Config) DashboardOnDevice() bool {
	return !c.System.DisableTun || c.APIListen.IsValid()
}

// DevMode returns if the development mode is enabled.
func (c *Config) DevMode() bool {
	return c.devMode.Load()
}

// SetDevMode sets the development mode.
func (c *Config) SetDevMode(mode bool) {
	c.devMode.Store(mode)
}

// Started returns the time when the router was started.
// Measured by when the config was created.
func (c *Config) Started() time.Time {
	return c.started
}

// Uptime returns the time since the router was started.
// Measured by when the config was created.
func (c *Config) Uptime() time.Duration {
	return time.Since(c.started)
}
