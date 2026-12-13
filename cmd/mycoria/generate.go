package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
)

func init() {
	configCmd.AddCommand(generateCmd)
	generateCmd.Flags().StringVar(&generateSuite, "suite", m.DefaultSuite,
		"set the suite of the identity to generate: "+strings.Join(m.SuiteNames(), ", "))
	generateCmd.Flags().BoolVar(&generateReplace, "replace", false,
		"replace an existing identity file of the suite, which deletes its private key and with it the router's address")
}

var (
	generateCmd = &cobra.Command{
		Use: "generate [2-letter country code; US needs state: US-DC; omit to ask reallyfreegeoip.org]",
		Long: "Generate a new identity of a suite (--suite), and a config if there is none. " +
			"Writes the identity into identity-<suite>.json in the config directory (--config-dir, or --dir; default ~/.mycoria), or into the file that --identity names, " +
			"and the config into config.yaml there unless it exists, and creates the config and the state directory. " +
			"Refuses to replace an identity file unless --replace is given, as it holds the private key of the router's address; " +
			"if the identity file exists and the config does not, writes only the config. " +
			"Does not read an existing config: if its router.address holds another identity of the suite, the router refuses to start until one of them is removed. " +
			"If your (2-letter) country code cannot be automatically detected using reallyfreegeoip.org, you will need to provide it yourself as the first argument. For the US, you also need to provide your state like US-DC.",
		RunE: generate,
	}

	generateSuite   string
	generateReplace bool
)

// generateEasing is how many easing values generate tries per key, which
// makes identities of post-quantum suites, whose keys take long to make, fast
// to generate; see m.GenerateRoutableAddressOfType.
const generateEasing = 1 << 16

func generate(cmd *cobra.Command, args []string) error {
	// Every error from here on carries its own hint, which the usage would
	// hide.
	cmd.SilenceUsage = true

	suite, ok := m.GetSuite(generateSuite)
	if !ok {
		return fmt.Errorf("unknown suite %q: use one of %s", generateSuite, strings.Join(m.SuiteNames(), ", "))
	}
	p, err := resolvePaths(*dirFlag, *configDirFlag, *stateDirFlag, *configFile)
	if err != nil {
		return err
	}
	p, err = p.withConfigDefaults()
	if err != nil {
		return err
	}
	stateDir, err := p.stateDirOrDefault()
	if err != nil {
		return err
	}
	identityPath := *identityFlag
	if identityPath == "" {
		identityPath = config.IdentityFile(p.configDir, generateSuite)
	}

	// Refuse what writeGenerated refuses before the slow parts.
	// writeGenerated checks again, when it writes.
	err = checkConfigName(p.configFile)
	if err != nil {
		return err
	}
	keep, err := keepIdentity(identityPath, p.configFile, generateReplace)
	switch {
	case err != nil:
		return err
	case keep:
		// Write only the config, without the slow parts.
		return writeGenerated(os.Stdout, p, stateDir, identityPath, generateSuite, nil, false)
	}

	var (
		geoMark   string
		usedGeoIP bool
	)
	if len(args) >= 1 {
		geoMark = args[0]
	}
	if geoMark == "" {
		geoIPMark, err := getGeoMarkFromGeoIP()
		if err != nil {
			return fmt.Errorf("failed to auto-detect country code: %w: pass the 2-letter country code as the first argument, such as DE, or US-DC for a US state", err)
		}
		geoMark = geoIPMark
		usedGeoIP = true
	}

	// Get country prefix.
	prefix, err := countryPrefix(os.Stderr, geoMark, usedGeoIP)
	if err != nil {
		return err
	}

	// Generate address.
	addr, _, err := m.GenerateRoutableAddressOfType(cmd.Context(), suite.KeyPairType(), []netip.Prefix{prefix}, m.CommonConflictingPrefixes, generateEasing)
	if err != nil {
		return fmt.Errorf("failed to generate address: %w", err)
	}

	return writeGenerated(os.Stdout, p, stateDir, identityPath, generateSuite, addr, generateReplace)
}

// keepIdentity reports whether generate keeps the identity file at
// identityPath and writes only the config: if the identity file exists, the
// config file does not, and replace is not set. If both exist and replace is
// not set, it returns the error for an existing identity, before the slow
// parts of generate.
func keepIdentity(identityPath, configFile string, replace bool) (bool, error) {
	if replace {
		return false, nil
	}
	_, err := os.Lstat(identityPath)
	if err != nil {
		return false, nil //nolint:nilerr // No identity to keep: generate one.
	}
	_, err = os.Lstat(configFile)
	if err == nil {
		return false, identityExistsError(identityPath)
	}
	return true, nil
}

// writeGenerated writes a default config into the config file unless that
// exists, and then the identity addr of the suite into the identity file at
// identityPath, replacing an existing one only if replace is set, and
// creates the config and the state directory with mode 0700. It prints to w
// what it wrote and kept, and how to run the router with it.
//
// If addr is nil, it keeps the identity file at identityPath, which exists,
// and writes only the config, with router.suite set to the suite, which the
// router checks against the identity when it starts; it refuses with the
// error for an existing identity if the config exists too.
//
// It does not read a config that it keeps. It refuses to write a new config
// file whose name does not end in .yaml or .yml, before it writes anything,
// as it writes YAML and the router reads such a file by its extension. It
// writes the config first, so that after a failure, the same command runs
// again: it keeps the config, while it would refuse to replace the identity.
func writeGenerated(w io.Writer, p paths, stateDir, identityPath, suite string, addr *m.Address, replace bool) error {
	err := checkConfigName(p.configFile)
	if err != nil {
		return err
	}

	// The directory flags do not move an identity file that --identity names.
	fromFlag := identityPath != config.IdentityFile(p.configDir, suite)
	identityHint := writeHint
	if fromFlag {
		identityHint = "run as a user who can write there, or pass another file with --identity"
	}
	for _, dir := range []struct{ path, hint string }{
		{p.configDir, writeHint},
		{stateDir, writeHint},
		{filepath.Dir(identityPath), identityHint},
	} {
		err := os.MkdirAll(dir.path, 0o700)
		if err != nil {
			return fmt.Errorf("create directory: %w: %s", err, dir.hint)
		}
	}

	// Writes to the terminal: a failed write must not stop the command.
	statePath := filepath.Join(stateDir, stateFileName)
	written, err := writeNewConfig(p.configFile, suite)
	switch {
	case err != nil:
		return err
	case !written && addr == nil:
		return identityExistsError(identityPath)
	case written:
		_, _ = fmt.Fprintf(w, "Wrote the config to %s\n", p.configFile)
	default:
		// Not read: it may set router.suite already, as when this command
		// runs again after a failure.
		_, _ = fmt.Fprintf(w, "Kept the config %s: to use this identity, set router.suite to %s in it, unless it does already\n", p.configFile, suite)
	}

	if addr == nil {
		_, _ = fmt.Fprintf(w, "Kept the identity file %s: pass --replace to replace it\n", identityPath)
	} else {
		err = writeIdentity(identityPath, addr, replace, identityHint)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(w, "Wrote the %s identity of %s to %s (private key, mode 0600)\n", suite, addr.IP, identityPath)
	}

	// Not read: a kept config may set the deprecated system.statePath, which
	// conflicts with a directory flag and else sets the state directory.
	switch {
	case written:
		_, _ = fmt.Fprintf(w, "The router keeps its state in %s\n", statePath)
	case p.stateDir != "":
		_, _ = fmt.Fprintf(w, "The router keeps its state in %s; remove system.statePath from the config if it sets it\n", statePath)
	default:
		_, _ = fmt.Fprintf(w, "The router keeps its state in %s, unless the config sets system.statePath, whose folder is then the state directory\n", statePath)
	}
	if fromFlag {
		_, _ = fmt.Fprintf(w, "Run the router with --identity %s\n", identityPath)
	}
	return nil
}

// writeIdentity writes the identity addr into the identity file at path,
// replacing an existing one only if replace is set; if it fails, the error
// ends in hint.
func writeIdentity(path string, addr *m.Address, replace bool, hint string) error {
	stored, err := addr.Store()
	if err != nil {
		return fmt.Errorf("store address: %w", err)
	}
	err = config.WriteIdentity(path, stored, replace)
	switch {
	case errors.Is(err, fs.ErrExist):
		return identityExistsError(path)
	case err != nil:
		return fmt.Errorf("%w: %s; the config is kept, so run this command again", err, hint)
	}
	return nil
}

// writeHint tells what to do when generate cannot write a file.
const writeHint = "run as a user who can write there, or pass other directories with --dir, --config-dir or --state-dir"

// writeNewConfig writes the default config of the suite into a new config
// file at path, with mode 0600, and reports whether it did: it keeps an
// existing file. It removes a file that it could not write completely, so
// that the next run writes it again.
func writeNewConfig(path, suite string) (bool, error) {
	data, err := yaml.Marshal(makeDefaultConfig(suite))
	if err != nil {
		return false, fmt.Errorf("marshal config: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	switch {
	case errors.Is(err, fs.ErrExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("write config: %w: %s", err, writeHint)
	}
	_, err = f.Write(data)
	err = errors.Join(err, f.Close())
	if err != nil {
		_ = os.Remove(path) // Leaves no partial config; the write error says what failed.
		return false, fmt.Errorf("write config %s: %w: %s", path, err, writeHint)
	}
	return true, nil
}

// checkConfigName refuses a config file that does not exist yet and whose
// name does not end in .yaml or .yml, as generate writes YAML and the router
// reads a config by its extension.
func checkConfigName(path string) error {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) &&
		filepath.Ext(path) != ".yaml" && filepath.Ext(path) != ".yml" {
		return fmt.Errorf("config %s: generate writes YAML, so the name must end in .yaml or .yml", path)
	}
	return nil
}

// identityExistsError returns the error for an identity file at path that
// generate would replace without --replace.
func identityExistsError(path string) error {
	return fmt.Errorf("identity file %s exists: it holds the private key of the router's address; pass --replace to delete it and generate a new one", path)
}

// countryPrefix returns the prefix of the country code geoMark, which comes
// from the geoip service if fromGeoIP is set, or else from the user. It prints
// a code from the geoip service to w only after GetCountryPrefix has accepted
// it, as the service could send escape sequences, which no known code holds.
func countryPrefix(w io.Writer, geoMark string, fromGeoIP bool) (netip.Prefix, error) {
	prefix, err := m.GetCountryPrefix(geoMark)
	if err != nil {
		if fromGeoIP {
			return netip.Prefix{}, fmt.Errorf("country code from geoip is invalid (%q), please set as argument", geoMark)
		}
		if geoMark == "US" {
			return netip.Prefix{}, errors.New("invalid country code: in case of the US, please specify the state like US-DC")
		}
		return netip.Prefix{}, fmt.Errorf("invalid country code %q: %w: pass the 2-letter country code as the first argument, such as DE, or US-DC for a US state", geoMark, err)
	}
	if fromGeoIP {
		// Only informs the user: a failed write must not stop the command.
		_, _ = fmt.Fprintf(w, "Got country code from geoip: %s\n\n", geoMark)
	}
	return prefix, nil
}

// makeDefaultConfig returns the config that generate writes, whose
// router.suite selects the identity of the suite.
func makeDefaultConfig(suite string) config.Store {
	// Get public IPs.
	var iana []string
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, addr := range addrs {
			netAddr, ok := addr.(*net.IPNet)
			if ok &&
				netAddr.IP.IsGlobalUnicast() &&
				!netAddr.IP.IsPrivate() &&
				!netAddr.IP.IsLinkLocalUnicast() {
				iana = append(iana, netAddr.IP.String())
			}
		}
	}

	return config.Store{
		Router: config.Router{
			Suite:       suite,
			Listen:      []string{"tcp:47369"},
			IANA:        iana,
			AutoConnect: true,
			Bootstrap:   []string{"tcp://bootstrap.mycoria.org:47369"},
		},
		ServiceConfigs: []config.ServiceConfig{{
			Name:   "ping",
			URL:    "icmp6:",
			Public: true,
		}},
	}
}

type reallyFreeGeoIPResponse struct {
	CountryCode string `json:"country_code"`
	RegionCode  string `json:"region_code"`
}

var usRegionCodeRegex = regexp.MustCompile("^[A-Z]{2}$")

func getGeoMarkFromGeoIP() (string, error) {
	// Get geoip data.
	resp, err := http.Get("https://reallyfreegeoip.org/json/")
	if err != nil {
		return "", fmt.Errorf("fetch geoip data: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	// Read body.
	bodyData, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read geoip response data: %w", err)
	}

	// Parse response.
	geoipResponse := &reallyFreeGeoIPResponse{}
	err = json.Unmarshal(bodyData, geoipResponse)
	if err != nil {
		return "", fmt.Errorf("parse geoip response: %w", err)
	}

	// Return geo marking code.
	if geoipResponse.CountryCode == "US" {
		if geoipResponse.RegionCode == "" || !usRegionCodeRegex.MatchString(geoipResponse.RegionCode) {
			return "", errors.New("geoip data does not specify US state")
		}
		return geoipResponse.CountryCode + "-" + geoipResponse.RegionCode, nil
	}
	return geoipResponse.CountryCode, nil
}
