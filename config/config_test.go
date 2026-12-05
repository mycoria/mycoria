package config

import "testing"

// solidV1 is the suite that a router selects by default.
const solidV1 = "SolidV1"

// TestSelectedSuite checks that router.suite selects any suite that routers
// support, and SolidV1 if it is not set, and that a config with a suite that
// routers do not support fails to load, so that a typo fails at startup
// instead of every key exchange.
func TestSelectedSuite(t *testing.T) {
	t.Parallel()

	tests := []struct {
		suite string
		want  string
		fails bool
	}{
		{suite: "", want: solidV1},
		{suite: solidV1, want: solidV1},
		{suite: "LiteV1", want: "LiteV1"},
		{suite: "ClassicV1", want: "ClassicV1"},
		{suite: "solidv1", fails: true},
		{suite: "ECDH-X25519/BLAKE3", fails: true},
	}
	for _, tt := range tests {
		t.Run(tt.suite, func(t *testing.T) {
			t.Parallel()

			c, err := Store{Router: Router{Suite: tt.suite}}.parse(true)
			if tt.fails {
				if err == nil {
					t.Fatalf("config with suite %q loaded", tt.suite)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := c.SelectedSuite(); got != tt.want {
				t.Fatalf("selected suite %q, want %q", got, tt.want)
			}
		})
	}
}
