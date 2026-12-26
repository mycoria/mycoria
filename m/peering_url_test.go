package m

import (
	"testing"
)

// TestPeeringURLParsing checks that peering URLs parse into their parts, with
// the path escaped, that they format back into their canonical form, and that
// a URL without a port, or with one outside 1-65535, is refused.
func TestPeeringURLParsing(t *testing.T) {
	t.Parallel()

	const (
		smtp    = "smtp"
		http    = "http"
		example = "example.com"
	)

	for _, test := range []struct {
		url       string
		want      PeeringURL
		formatted string // Empty: the URL itself.
	}{
		{url: "tcp:47369", want: PeeringURL{Protocol: "tcp", Port: 47369}},
		{url: "mycoria:47369", want: PeeringURL{Protocol: "mycoria", Port: 47369}},
		{url: "smtp:25", want: PeeringURL{Protocol: smtp, Port: 25}},
		{url: "smtp://:25", want: PeeringURL{Protocol: smtp, Port: 25}, formatted: "smtp:25"},
		{url: "smtp:587", want: PeeringURL{Protocol: smtp, Port: 587}},
		{url: "imap:143", want: PeeringURL{Protocol: "imap", Port: 143}},
		{url: "http:80", want: PeeringURL{Protocol: http, Port: 80}},
		{url: "http://example.com:80", want: PeeringURL{Protocol: http, Domain: example, Port: 80}},
		{url: "https:443", want: PeeringURL{Protocol: "https", Port: 443}},
		{url: "ws:80", want: PeeringURL{Protocol: "ws", Port: 80}},
		{
			url:  "wss://example.com:443/mycoria",
			want: PeeringURL{Protocol: "wss", Domain: example, Port: 443, Path: "/mycoria"},
		},
		{
			url:       "http://example.com:80/test test",
			want:      PeeringURL{Protocol: http, Domain: example, Port: 80, Path: "/test%20test"},
			formatted: "http://example.com:80/test%20test",
		},
		{
			url:  "http://example.com:80/test%20test",
			want: PeeringURL{Protocol: http, Domain: example, Port: 80, Path: "/test%20test"},
		},
		{
			url:  "http://example.com:80/test?key=value",
			want: PeeringURL{Protocol: http, Domain: example, Port: 80, Path: "/test?key=value"},
		},
	} {
		t.Run(test.url, func(t *testing.T) {
			t.Parallel()

			got, err := ParsePeeringURL(test.url)
			if err != nil {
				t.Fatal(err)
			}
			if *got != test.want {
				t.Errorf("parsed %+v, want %+v", *got, test.want)
			}
			wantFormatted := test.formatted
			if wantFormatted == "" {
				wantFormatted = test.url
			}
			if formatted := got.String(); formatted != wantFormatted {
				t.Errorf("formatted %q, want %q", formatted, wantFormatted)
			}
		})
	}

	for _, url := range []string{"tcp", "tcp:", "tcp:0", "tcp:65536"} {
		t.Run("refuse "+url, func(t *testing.T) {
			t.Parallel()

			_, err := ParsePeeringURL(url)
			if err == nil {
				t.Error("parsed")
			}
		})
	}
}
