package mgr

import "testing"

// testModule is a module whose Manager dereferences it, as most modules' do.
type testModule struct{ mgr *Manager }

func (m *testModule) Manager() *Manager { return m.mgr }
func (m *testModule) Start() error      { return nil }
func (m *testModule) Stop() error       { return nil }

// TestNewGroupSkipsNilModules checks that NewGroup skips nil modules, also
// nil pointers of a module type, such as an optional module that the config
// leaves out, instead of panicking on them.
func TestNewGroupSkipsNilModules(t *testing.T) {
	t.Parallel()

	var missing *testModule
	present := &testModule{mgr: New("present")}
	g := NewGroup(nil, missing, present)
	if len(g.modules) != 1 || g.modules[0].module != present {
		t.Errorf("group has %d modules, want only the present one", len(g.modules))
	}
}
