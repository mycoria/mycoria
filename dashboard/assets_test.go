package dashboard

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strings"
	"testing"
)

// TestAssetsServed checks that every asset that a template or a stylesheet
// refers to is embedded and served with its content type. A page would lose
// its look or its logo otherwise: browsers ignore an SVG image of another
// content type, and, as the API sends nosniff, also a stylesheet or a script.
func TestAssetsServed(t *testing.T) {
	t.Parallel()

	contentTypes := map[string]string{
		".css":   "text/css",
		".js":    "javascript",
		".svg":   "image/svg+xml",
		".woff2": "font/woff2",
	}
	refRegex := regexp.MustCompile(`["'(](/assets/|\./)([^"'()?#]+)`)

	// Collect the assets, by the file that refers to them first.
	assets := make(map[string]string)
	for _, source := range []struct {
		files   fs.FS
		pattern string
	}{
		{templateFS, "views/*.html"},
		{templateFS, "views/include/*.html"},
		{assetsFS, "assets/*.css"},
	} {
		names, err := fs.Glob(source.files, source.pattern)
		if err != nil {
			t.Fatal(err)
		}
		if len(names) == 0 {
			t.Fatalf("no files match %s", source.pattern)
		}
		for _, name := range names {
			data, err := fs.ReadFile(source.files, name)
			if err != nil {
				t.Fatal(err)
			}
			for _, ref := range refRegex.FindAllStringSubmatch(string(data), -1) {
				asset := "/assets/" + ref[2]
				if _, ok := assets[asset]; !ok {
					assets[asset] = name
				}
			}
		}
	}
	if len(assets) == 0 {
		t.Fatal("no file refers to an asset")
	}

	d := &Dashboard{assetServer: http.FileServerFS(assetsFS), assetsEtag: `"test"`}
	for asset, name := range assets {
		t.Run(asset, func(t *testing.T) {
			t.Parallel()

			want, ok := contentTypes[path.Ext(asset)]
			if !ok {
				t.Fatalf("%s refers to an asset of an unknown type: add it to contentTypes", name)
			}
			rec := httptest.NewRecorder()
			d.serveAssets(rec, httptest.NewRequest(http.MethodGet, asset, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("%s refers to it, got status %d", name, rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); !strings.Contains(got, want) {
				t.Errorf("got content type %q, want %q", got, want)
			}
		})
	}
}
