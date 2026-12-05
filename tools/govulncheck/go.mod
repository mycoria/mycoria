// govulncheck, pinned so that CI and `just vuln` use the same version. It has
// its own module, apart from golangci-lint in tools/go.mod, so that each tool
// builds with the dependencies it was released with: in one module, Go would
// raise the dependencies the two share to the higher version. To upgrade, run
// in this directory: go get -tool golang.org/x/vuln/cmd/govulncheck@<version> && go mod tidy
// (tidy drops the old version from go.sum, which `just modules` requires).
module github.com/mycoria/mycoria/tools/govulncheck

go 1.27

tool golang.org/x/vuln/cmd/govulncheck

require (
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/telemetry v0.0.0-20261116191925-e77a43154acb // indirect
	golang.org/x/tools v0.53.0 // indirect
	golang.org/x/vuln v1.10.0 // indirect
)
