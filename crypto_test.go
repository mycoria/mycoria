package mycoria

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

// cropPath is crop's module path.
const cropPath = "github.com/mycoria/crop"

// isCryptoPackage reports whether the package at path is an external
// cryptography package that the tests know: crop, the standard library's
// crypto and hash packages, golang.org/x/crypto, and some modules with
// primitives that code might reach for instead of crop.
func isCryptoPackage(importPath string) bool {
	return inPackages(importPath, []string{
		cropPath,
		"crypto",
		"hash",
		"golang.org/x/crypto",
		"github.com/zeebo/blake3",
		"lukechampine.com/blake3",
		"filippo.io",
		"github.com/cloudflare/circl",
	})
}

// inPackages reports whether importPath is one of the packages or below one,
// as the later major versions of a module are.
func inPackages(importPath string, packages []string) bool {
	return slices.ContainsFunc(packages, func(p string) bool {
		return importPath == p || strings.HasPrefix(importPath, p+"/")
	})
}

// allowedCryptoImports are the cryptography packages that Mycoria's non-test
// code may import: crop, which holds the primitives; crypto/rand and
// crypto/subtle, which crop does not replace; and hash, for the hash.Hash
// that crop.Hash.New returns. A package goes on this list only with the
// reason why crop cannot serve, and with the maintainer's approval.
var allowedCryptoImports = []string{cropPath, "crypto/rand", "crypto/subtle", "hash"}

// weakRandomImports are the packages of predictable random numbers, which
// non-test code must not import, nor a package below one, such as
// math/rand/v2, so that randomness comes from crypto/rand. gofakeit, which
// tests use, draws from math/rand.
var weakRandomImports = []string{"math/rand", "golang.org/x/exp/rand", "github.com/brianvoe/gofakeit"}

// TestCryptoImports checks that Mycoria's non-test code imports no
// cryptography package but allowedCryptoImports, so that primitives come
// from crop, as AGENTS.md requires, and no package of weakRandomImports. It
// reads every non-test file of the module, whatever platform its build
// constraints are for, so that it checks the code of every platform.
func TestCryptoImports(t *testing.T) {
	t.Parallel()

	// The tests run in the module root.
	fsys := os.DirFS(".")
	files, err := moduleGoFiles(fsys)
	if err != nil {
		t.Fatal(err)
	}
	// Fail on an empty walk, so that the test cannot pass having read nothing.
	if len(files) == 0 {
		t.Fatal("found no Go files")
	}
	fset := token.NewFileSet()
	for _, file := range files {
		src, err := fs.ReadFile(fsys, file)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, file, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range f.Imports {
			imported, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if why := refusedImport(imported); why != "" {
				t.Errorf("%s:%d: imports %s: %s", file, fset.Position(spec.Pos()).Line, imported, why)
			}
		}
	}
}

// moduleGoFiles returns the non-test Go files of the module in fsys, by
// their paths in it. It leaves out nested modules and what the go tool
// leaves out of ./...: directories named testdata, the directories below
// one named vendor, which hold other modules' code, and files and
// directories whose names start with . or _. It walks the directories
// itself, as go list leaves out a package whose files are all for another
// platform.
func moduleGoFiles(fsys fs.FS) ([]string, error) {
	var files []string
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || name == "." {
			return err
		}
		base := d.Name()
		ignored := strings.HasPrefix(base, ".") || strings.HasPrefix(base, "_")
		if d.IsDir() {
			if ignored || base == "testdata" || path.Base(path.Dir(name)) == "vendor" {
				return fs.SkipDir
			}
			// A nested module has a go.mod file; a directory of that name
			// makes none, as for the go tool.
			info, err := fs.Stat(fsys, path.Join(name, "go.mod"))
			if err == nil && !info.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if ignored || !strings.HasSuffix(base, ".go") || strings.HasSuffix(base, "_test.go") {
			return nil
		}
		files = append(files, name)
		return nil
	})
	return files, err
}

// TestModuleGoFiles checks that moduleGoFiles finds the non-test Go files of
// every platform, also in a package whose files are all for another one and
// in a directory named vendor, and leaves out testdata, the directories
// below a vendor directory, names that start with . or _, and nested
// modules, so that TestCryptoImports reads all of the module's code and no
// other module's.
func TestModuleGoFiles(t *testing.T) {
	t.Parallel()

	// The paths of a module, and whether moduleGoFiles must return each. A
	// path that ends in a slash is a directory.
	tree := map[string]bool{
		"go.mod":          false,
		"a.go":            true,
		"a_test.go":       false,
		"_a.go":           false,
		".a.go":           false,
		"w/w_windows.go":  true,
		"l/l_linux.go":    true,
		"testdata/a.go":   false,
		"vendor/a.go":     true,
		"vendor/v/a.go":   false,
		"x/vendor/a.go":   true,
		"x/vendor/y/a.go": false,
		"_skip/a.go":      false,
		".hidden/a.go":    false,
		"sub/go.mod":      false,
		"sub/a.go":        false,
		"gm/go.mod/":      false,
		"gm/a.go":         true,
		"doc/readme.md":   false,
	}
	fsys := make(fstest.MapFS)
	var want []string
	for name, wanted := range tree {
		if dir, ok := strings.CutSuffix(name, "/"); ok {
			fsys[dir] = &fstest.MapFile{Mode: fs.ModeDir}
			continue
		}
		fsys[name] = &fstest.MapFile{}
		if wanted {
			want = append(want, name)
		}
	}

	got, err := moduleGoFiles(fsys)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("moduleGoFiles = %v, want %v", got, want)
	}
}

// refusedImport returns why Mycoria's non-test code must not import the
// package at importPath, one in weakRandomImports or a cryptography package
// other than allowedCryptoImports, or "" if it may.
func refusedImport(importPath string) string {
	switch {
	case inPackages(importPath, weakRandomImports):
		return "take random numbers from crypto/rand"
	case isCryptoPackage(importPath) && !slices.Contains(allowedCryptoImports, importPath):
		return "use crop; a new entry in allowedCryptoImports needs the maintainer's approval"
	}
	return ""
}

// TestRefusedImport checks the rule that TestCryptoImports applies to each
// import: it refuses predictable random numbers and the cryptography
// packages that crop replaces, and allows the rest, so that a change to the
// rule that lets every import pass, or refuses an allowed one, fails.
func TestRefusedImport(t *testing.T) {
	t.Parallel()

	// Whether refusedImport refuses the import path.
	tests := map[string]bool{
		"encoding/binary":                 false,
		"math/rand":                       true,
		"math/rand/v2":                    true,
		"math/random":                     false,
		"golang.org/x/exp/rand":           true,
		"github.com/brianvoe/gofakeit":    true,
		"github.com/brianvoe/gofakeit/v7": true,
		"crypto/sha256":                   true,
		"crypto/ed25519":                  true,
		"golang.org/x/crypto/blake2b":     true,
		"github.com/zeebo/blake3":         true,
		"filippo.io/edwards25519":         true,
	}
	for _, importPath := range allowedCryptoImports {
		tests[importPath] = false
	}
	for importPath, want := range tests {
		t.Run(importPath, func(t *testing.T) {
			t.Parallel()

			if refused := refusedImport(importPath) != ""; refused != want {
				t.Errorf("refusedImport(%q) refuses: %v, want %v", importPath, refused, want)
			}
		})
	}
}
