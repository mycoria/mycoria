//go:build !darwin

package dns

// addToSystem does nothing: Windows gets the DNS server with the settings of
// the interface, and on Linux, the user sets up what the router advertisement
// does not.
func (srv *Server) addToSystem() {}

// removeFromSystem does nothing, as addToSystem.
func (srv *Server) removeFromSystem() {}
