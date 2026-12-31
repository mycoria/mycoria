package mycoria

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
)

// cryptoInventoryFile is the guide whose inventory lists every use of an
// external cryptography package in Mycoria's code.
const cryptoInventoryFile = "REVIEW_CRYPTO.md"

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

// cryptoUse is a use of a function, method or package variable of an external
// cryptography package in Mycoria's code: in the file, given relative to the
// module root, and the site, a function, a method as Type.Method, or a
// package variable, which is where the inventory lists it.
type cryptoUse struct {
	file, site, callee string
}

// TestCryptoInventory checks that the inventory in REVIEW_CRYPTO.md lists
// every use of an external cryptography package in Mycoria's non-test code,
// and nothing else, so that a new call into crop or the standard library's
// cryptography cannot go in without a reviewed entry, and the inventory
// stays true as code moves. It type-checks the code, so that it finds method
// calls on crop's types also where crop is not imported. It checks the files
// of every system in supportedOS.
func TestCryptoInventory(t *testing.T) {
	t.Parallel()

	found := findCryptoUses(t)
	listed := readCryptoInventory(t)

	missing := make(map[[2]string][]string)
	for use, pos := range found {
		if _, ok := listed[use]; !ok {
			t.Errorf("%s:%d: %s uses %s, which %s does not list", use.file, pos.Line, use.site, use.callee, cryptoInventoryFile)
			key := [2]string{use.file, use.site}
			missing[key] = append(missing[key], use.callee)
		}
	}
	for use, line := range listed {
		if _, ok := found[use]; !ok {
			t.Errorf("%s:%d: %s %s does not use %s: remove it from the inventory", cryptoInventoryFile, line, use.file, use.site, use.callee)
		}
	}
	if len(missing) > 0 {
		var rows strings.Builder
		for _, key := range slices.SortedFunc(maps.Keys(missing), func(a, b [2]string) int { return slices.Compare(a[:], b[:]) }) {
			callees := missing[key]
			slices.Sort(callees)
			fmt.Fprintf(&rows, "| `%s` `%s` | `%s` | | | |\n", key[0], key[1], strings.Join(callees, "`, `"))
		}
		t.Errorf("add these rows to the inventory in %s, with the purpose, the input and what is checked:\n%s", cryptoInventoryFile, rows.String())
	}
}

// listedPackage is what `go list -json` reports of a package.
type listedPackage struct {
	ImportPath string
	Dir        string
	Export     string
	GoFiles    []string
	Module     *struct{ Main bool }
}

// goList runs go list for the operating system goos with the arguments and
// returns the packages that it reports, or an error if it fails, as it does
// for a package that does not build. It lists what a build for amd64 takes,
// without cgo and the race detector, as Go can build that for each of
// supportedOS on every machine. It ignores a go.work file, as in a workspace
// every member counts as a main module, so that crop's own code would pass
// for Mycoria's.
func goList(goos string, args ...string) ([]listedPackage, error) {
	cmd := exec.Command("go", append([]string{"list", "-race=false"}, args...)...)
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w\n%s", err, stderr.String())
	}

	var pkgs []listedPackage
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p listedPackage
		err := dec.Decode(&p)
		if errors.Is(err, io.EOF) {
			return pkgs, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode go list output: %w", err)
		}
		pkgs = append(pkgs, p)
	}
}

// supportedOS are the operating systems that Mycoria supports. The code is
// type-checked for each, so that the tests see the files of all of them.
var supportedOS = []string{"linux", "windows", "darwin"}

// checkedPackage is a package of the main module, type-checked from source:
// its non-test files for one of supportedOS, and what the type check found
// out about them.
type checkedPackage struct {
	files []*ast.File
	info  *types.Info
}

// checkedModule is the main module, type-checked from source: its file set,
// whose file names are slash-separated paths relative to the module root; its
// packages for each of supportedOS, so that most files are in it once for
// each; and the paths of the export data of its packages and their
// dependencies for the last of supportedOS, by import path.
type checkedModule struct {
	fset    *token.FileSet
	pkgs    []checkedPackage
	exports map[string]string
}

// typeCheckOnce type-checks the module once for all tests.
var typeCheckOnce = sync.OnceValues(typeCheck)

// typeCheckModule returns the main module, type-checked from source with the
// export data of its dependencies, which `go list -export` builds. It
// type-checks once for all tests, and fails every test that calls it if the
// type check fails.
func typeCheckModule(t *testing.T) checkedModule {
	t.Helper()

	mod, err := typeCheckOnce()
	if err != nil {
		t.Fatal(err)
	}
	return mod
}

// typeCheck is typeCheckModule without the cache. It runs in the module
// root, as the tests do.
func typeCheck() (checkedModule, error) {
	mod := checkedModule{fset: token.NewFileSet()}
	for _, goos := range supportedOS {
		err := mod.add(goos)
		if err != nil {
			return checkedModule{}, fmt.Errorf("for %s: %w", goos, err)
		}
	}
	return mod, nil
}

// add type-checks the main module for goos and adds its packages.
func (mod *checkedModule) add(goos string) error {
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	// Without -buildvcs=false, go list asks git about the main package, and
	// fails where git refuses to answer, such as in another user's checkout.
	listed, err := goList(goos, "-buildvcs=false", "-deps", "-export", "-json=ImportPath,Dir,Export,GoFiles,Module", "./...")
	if err != nil {
		return err
	}
	mod.exports = make(map[string]string)
	for _, p := range listed {
		mod.exports[p.ImportPath] = p.Export
	}

	imp := exportImporter(mod.fset, mod.exports)
	for _, p := range listed {
		if p.Module == nil || !p.Module.Main {
			continue
		}
		files := make([]*ast.File, 0, len(p.GoFiles))
		for _, name := range p.GoFiles {
			file := filepath.Join(p.Dir, name)
			src, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, file)
			if err != nil {
				return err
			}
			f, err := parser.ParseFile(mod.fset, filepath.ToSlash(rel), src, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			files = append(files, f)
		}
		pkg, err := checkFiles(imp, mod.fset, p.ImportPath, files)
		if err != nil {
			return err
		}
		mod.pkgs = append(mod.pkgs, pkg)
	}
	return nil
}

// TestTypeCheckModule checks that typeCheckModule covers every non-test Go
// file of the module, so that the tests that search its result, such as
// TestSecretsStayOutOfLogs, miss nothing in a file that is built for one
// system only, or that goList lists for none of supportedOS.
func TestTypeCheckModule(t *testing.T) {
	t.Parallel()

	mod := typeCheckModule(t)
	checked := make(map[string]bool)
	for _, p := range mod.pkgs {
		for _, f := range p.files {
			checked[mod.fset.Position(f.Package).Filename] = true
		}
	}
	files, err := moduleGoFiles(os.DirFS("."))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if !checked[file] {
			t.Errorf("%s is not type-checked: goList lists it for none of %s", file, strings.Join(supportedOS, ", "))
		}
	}
}

// exportImporter returns an importer that reads the export data of the
// files in exports, by import path. Like every gc importer, it is not safe
// for concurrent use.
func exportImporter(fset *token.FileSet, exports map[string]string) types.Importer {
	return importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file := exports[path]
		if file == "" {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(file)
	})
}

// checkFiles type-checks the files as the package at path, with imp for
// their imports.
func checkFiles(imp types.Importer, fset *token.FileSet, path string, files []*ast.File) (checkedPackage, error) {
	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Uses:       make(map[*ast.Ident]types.Object),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	conf := types.Config{Importer: imp}
	_, err := conf.Check(path, fset, files, info)
	if err != nil {
		return checkedPackage{}, fmt.Errorf("type-check %s: %w", path, err)
	}
	return checkedPackage{files: files, info: info}, nil
}

// findCryptoUses returns every use of an external cryptography package in
// the non-test code of the main module, with the position of one of them.
func findCryptoUses(t *testing.T) map[cryptoUse]token.Position {
	t.Helper()

	mod := typeCheckModule(t)
	found := make(map[cryptoUse]token.Position)
	for _, p := range mod.pkgs {
		selections := make(map[*ast.Ident]*types.Selection, len(p.info.Selections))
		for expr, sel := range p.info.Selections {
			selections[expr.Sel] = sel
		}
		for _, f := range p.files {
			file := mod.fset.Position(f.Package).Filename
			for _, decl := range f.Decls {
				for _, site := range declSites(decl) {
					ast.Inspect(site.node, func(n ast.Node) bool {
						id, ok := n.(*ast.Ident)
						if !ok {
							return true
						}
						callee, ok := cryptoCallee(p.info.Uses[id], selections[id])
						if !ok {
							return true
						}
						use := cryptoUse{file: file, site: site.name, callee: callee}
						if _, seen := found[use]; !seen {
							found[use] = mod.fset.Position(id.Pos())
						}
						return true
					})
				}
			}
		}
	}
	return found
}

// declSite is a site of a declaration and its syntax: a function, a method
// as Type.Method, or a package variable or constant by its first name.
type declSite struct {
	name string
	node ast.Node
}

// declSites returns the sites of a declaration: the function or method, or
// every spec of a var or const declaration, also those of the same name,
// such as two blank ones.
func declSites(decl ast.Decl) []declSite {
	switch decl := decl.(type) {
	case *ast.FuncDecl:
		name := decl.Name.Name
		if decl.Recv != nil && len(decl.Recv.List) > 0 {
			name = receiverName(decl.Recv.List[0].Type) + "." + name
		}
		return []declSite{{name, decl}}
	case *ast.GenDecl:
		var sites []declSite
		for _, spec := range decl.Specs {
			if spec, ok := spec.(*ast.ValueSpec); ok && len(spec.Names) > 0 {
				sites = append(sites, declSite{spec.Names[0].Name, spec})
			}
		}
		return sites
	}
	return nil
}

// receiverName returns the name of a method's receiver type, without a
// pointer or type parameters.
func receiverName(expr ast.Expr) string {
	for {
		switch e := expr.(type) {
		case *ast.StarExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.IndexListExpr:
			expr = e.X
		case *ast.ParenExpr:
			expr = e.X
		case *ast.Ident:
			return e.Name
		default:
			return fmt.Sprintf("%T", expr)
		}
	}
}

// TestDeclSites checks that declSites returns a function, a method as
// Type.Method, and every spec of a var group, also two blank ones, each with
// the syntax that holds its body or values, so that no use of crop in a
// declaration escapes the inventory. Each site's string literals show what
// its syntax covers.
func TestDeclSites(t *testing.T) {
	t.Parallel()

	const src = `package p

type T struct{}

func use(string) int { return 0 }

func f() { use("f") }

func (*T) m() { use("m") }

var (
	_    = use("a")
	_    = use("b")
	x, y = use("x"), use("y")
)
`
	f, err := parser.ParseFile(token.NewFileSet(), "p.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, decl := range f.Decls {
		for _, site := range declSites(decl) {
			var lits []string
			ast.Inspect(site.node, func(n ast.Node) bool {
				if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					lits = append(lits, lit.Value)
				}
				return true
			})
			got = append(got, site.name+":"+strings.Join(lits, ","))
		}
	}
	want := []string{`use:`, `f:"f"`, `T.m:"m"`, `_:"a"`, `_:"b"`, `x:"x","y"`}
	if !slices.Equal(got, want) {
		t.Errorf("sites %q, want %q", got, want)
	}
}

// cryptoCallee returns the name that the inventory gives a use of obj, and
// whether it is a function, method or package variable of an external
// cryptography package. A method takes its name from the type of the value
// that it is called on, if that type is of such a package, as for Write on a
// hash.Hash, which it inherits from io.Writer, else from the type that
// declares it.
func cryptoCallee(obj types.Object, sel *types.Selection) (string, bool) {
	switch obj := obj.(type) {
	case *types.Func:
		fn := obj.Origin()
		if sel != nil {
			if tn := typeName(sel.Recv()); tn != nil && tn.Pkg() != nil && isCryptoPackage(tn.Pkg().Path()) {
				return qualify(tn.Pkg(), tn.Name()+"."+fn.Name()), true
			}
		}
		if fn.Pkg() == nil || !isCryptoPackage(fn.Pkg().Path()) {
			return "", false
		}
		name := fn.Name()
		if recv := fn.Signature().Recv(); recv != nil {
			if tn := typeName(recv.Type()); tn != nil {
				name = tn.Name() + "." + name
			}
		}
		return qualify(fn.Pkg(), name), true
	case *types.Var:
		if obj.Pkg() == nil || obj.Parent() != obj.Pkg().Scope() || !isCryptoPackage(obj.Pkg().Path()) {
			return "", false
		}
		return qualify(obj.Pkg(), obj.Name()), true
	}
	return "", false
}

// typeName returns the name of the named type t or *t, or nil.
func typeName(t types.Type) *types.TypeName {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	if n, ok := t.(*types.Named); ok {
		return n.Obj()
	}
	return nil
}

// qualify returns name qualified with the package's path, or with "crop" for
// crop.
func qualify(pkg *types.Package, name string) string {
	path := pkg.Path()
	if path == cropPath {
		path = "crop"
	}
	return path + "." + name
}

// inventoryRow matches a row of the inventory: the file and the site, then
// the callees, each in backticks.
var (
	inventoryRow = regexp.MustCompile("^\\| *`([^`]+\\.go)` `([^`]+)` *\\|([^|]*)\\|")
	backticked   = regexp.MustCompile("`([^`]+)`")
)

// readCryptoInventory returns the uses that the inventory in
// cryptoInventoryFile lists, with the line of each.
func readCryptoInventory(t *testing.T) map[cryptoUse]int {
	t.Helper()

	data, err := os.ReadFile(cryptoInventoryFile)
	if err != nil {
		t.Fatal(err)
	}
	listed := make(map[cryptoUse]int)
	for i, text := range strings.Split(string(data), "\n") {
		line := i + 1
		match := inventoryRow.FindStringSubmatch(text)
		if match == nil {
			continue
		}
		callees := backticked.FindAllStringSubmatch(match[3], -1)
		if len(callees) == 0 {
			t.Errorf("%s:%d: inventory row without a callee", cryptoInventoryFile, line)
		}
		for _, callee := range callees {
			use := cryptoUse{file: match[1], site: match[2], callee: callee[1]}
			if first, ok := listed[use]; ok {
				t.Errorf("%s:%d: %s %s lists %s again, as line %d does", cryptoInventoryFile, line, use.file, use.site, use.callee, first)
				continue
			}
			listed[use] = line
		}
	}
	if len(listed) == 0 {
		t.Fatalf("%s has no inventory rows", cryptoInventoryFile)
	}
	return listed
}

// secretTypes are the types whose values can show a private key when they are
// logged, by package path. An address in storage holds the key as a string,
// which fmt prints, also in what holds the address, such as config.Store. A
// stored key hides its key from fmt, but not from an encoder, such as slog's
// JSON handler. crop's other objects, such as key pairs, show their keys to
// neither.
var secretTypes = map[string][]string{
	cropPath:                       {"StoredKey"},
	"github.com/mycoria/mycoria/m": {"AddressStorage"},
}

// TestSecretsStayOutOfLogs checks that no call in Mycoria's non-test code
// passes a value of secretTypes, or one that holds such a value, to a
// parameter of type any that fmt formats: one of a function of fmt, log or
// log/slog, or a variadic one, which logging and error helpers have, so that a
// log line or an error cannot print a key. Encoders such as json.Marshal,
// which take one value of type any, stay allowed: they write the identity
// file. It checks the files of every system in supportedOS.
func TestSecretsStayOutOfLogs(t *testing.T) {
	t.Parallel()

	mod := typeCheckModule(t)
	reported := make(map[string]bool)
	for _, p := range mod.pkgs {
		for _, arg := range formattedSecrets(p) {
			// A file is in mod once for each system that it is built for.
			pos := mod.fset.Position(arg.Pos())
			if reported[pos.String()] {
				continue
			}
			reported[pos.String()] = true
			t.Errorf("%s:%d: passes a %s to be formatted, which is or holds a value of secretTypes and so can show a private key: pass only what the line needs of it, and no key", pos.Filename, pos.Line, p.info.Types[arg].Type)
		}
	}
}

// formattedSecrets returns the arguments in the package's files that hold a
// value of secretTypes and that a call passes to be formatted.
func formattedSecrets(p checkedPackage) []ast.Expr {
	var found []ast.Expr
	for _, f := range p.files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			for _, arg := range formattedArgs(p.info, call) {
				if tv, ok := p.info.Types[arg]; ok && holdsSecret(tv.Type, nil) {
					found = append(found, arg)
				}
			}
			return true
		})
	}
	return found
}

// secretsProbe is a package whose lines that end in "// flagged" pass a
// value that can show a private key to be formatted, and whose other lines
// pass only what shows none, or a key to an encoder.
const secretsProbe = `package probe

import (
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/m"
)

type node struct {
	next *node
	key  *crop.StoredKey
}

type list struct{ next *list }

func logf(format string, args ...any) {}

func probe(kp crop.KeyPair, stored *crop.StoredKey, storage m.AddressStorage, cfg *config.Config, addr *m.Address, public m.PublicAddress) {
	slog.Info("key", "stored", stored) // flagged
	_ = fmt.Errorf("address: %v", storage) // flagged
	logf("config: %v", cfg) // flagged
	_ = slog.Any("stored", stored) // flagged
	logf("", node{}) // flagged
	logf("", []m.AddressStorage{storage}) // flagged
	logf("", [1]*crop.StoredKey{stored}) // flagged
	logf("", map[string]*crop.StoredKey{}) // flagged
	logf("", map[m.AddressStorage]bool{}) // flagged
	fmt.Println(kp, addr, public, addr.IP, list{})
	_, _ = json.Marshal(storage)
}
`

// TestFormattedSecrets checks that the search of TestSecretsStayOutOfLogs
// finds each kind of value that can show a private key where a call passes it
// to be formatted, and nothing else, so that a change to the search that
// makes it find nothing, or flag an address, fails.
func TestFormattedSecrets(t *testing.T) {
	t.Parallel()

	mod := typeCheckModule(t)
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "probe.go", secretsProbe, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	p, err := checkFiles(exportImporter(fset, mod.exports), fset, "probe", []*ast.File{f})
	if err != nil {
		t.Fatal(err)
	}

	var want []int
	for _, c := range f.Comments {
		if c.Text() == "flagged\n" {
			want = append(want, fset.Position(c.Pos()).Line)
		}
	}
	found := formattedSecrets(p)
	got := make([]int, 0, len(found))
	for _, arg := range found {
		got = append(got, fset.Position(arg.Pos()).Line)
	}
	if !slices.Equal(got, want) {
		t.Errorf("flagged lines %v, want %v", got, want)
	}
}

// formattedArgs returns the arguments of the call that it passes to a
// parameter of type any of a function of fmt, log or log/slog, or to a
// variadic parameter of type any.
func formattedArgs(info *types.Info, call *ast.CallExpr) []ast.Expr {
	tv, ok := info.Types[call.Fun]
	if !ok || tv.IsType() {
		return nil
	}
	sig, ok := types.Unalias(tv.Type).Underlying().(*types.Signature)
	if !ok {
		return nil
	}
	formatter := false
	if fn, ok := calledFunc(info, call.Fun); ok && fn.Pkg() != nil {
		switch fn.Pkg().Path() {
		case "fmt", "log", "log/slog":
			formatter = true
		}
	}
	params := sig.Params()
	var args []ast.Expr
	for i, arg := range call.Args {
		var param types.Type
		variadic := sig.Variadic() && i >= params.Len()-1
		switch {
		case variadic && call.Ellipsis.IsValid():
			continue
		case variadic:
			param = params.At(params.Len() - 1).Type().(*types.Slice).Elem() //nolint:forcetypeassert // A variadic parameter is a slice.
		case i < params.Len():
			param = params.At(i).Type()
		default:
			continue
		}
		iface, ok := types.Unalias(param).Underlying().(*types.Interface)
		if ok && iface.Empty() && (variadic || formatter) {
			args = append(args, arg)
		}
	}
	return args
}

// calledFunc returns the function or method that the call expression fun
// names, if it names one.
func calledFunc(info *types.Info, fun ast.Expr) (*types.Func, bool) {
	switch fun := ast.Unparen(fun).(type) {
	case *ast.Ident:
		fn, ok := info.Uses[fun].(*types.Func)
		return fn, ok
	case *ast.SelectorExpr:
		fn, ok := info.Uses[fun.Sel].(*types.Func)
		return fn, ok
	}
	return nil, false
}

// holdsSecret reports whether a value of type t is of secretTypes, or a
// pointer, struct, array, slice or map that leads to such a value. It follows
// every pointer, as encoders do, although fmt follows only the operand itself.
// It does not look into the types in seen, so that it ends for a type that
// leads to itself.
func holdsSecret(t types.Type, seen map[*types.Named]bool) bool {
	t = types.Unalias(t)
	if named, ok := t.(*types.Named); ok {
		obj := named.Obj()
		if obj.Pkg() != nil && slices.Contains(secretTypes[obj.Pkg().Path()], obj.Name()) {
			return true
		}
		if seen[named] {
			return false
		}
		if seen == nil {
			seen = make(map[*types.Named]bool)
		}
		seen[named] = true
	}
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		return holdsSecret(u.Elem(), seen)
	case *types.Struct:
		for field := range u.Fields() {
			if holdsSecret(field.Type(), seen) {
				return true
			}
		}
	case *types.Array:
		return holdsSecret(u.Elem(), seen)
	case *types.Slice:
		return holdsSecret(u.Elem(), seen)
	case *types.Map:
		return holdsSecret(u.Key(), seen) || holdsSecret(u.Elem(), seen)
	}
	return false
}
