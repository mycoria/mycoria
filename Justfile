# Justfile for Mycoria

# Check this module on its own, as CI does: a go.work in a parent directory
# would otherwise build it against other modules, or fail if it leaves it out.
export GOWORK := "off"

# Default recipe: list all available commands
default:
    @just --list

# Check the golangci-lint config, as CI does, then lint the code changed since .golangci.yml's new-from-rev, with the version pinned in tools/go.mod
lint:
    @echo "Running golangci-lint..."
    @go tool -modfile=tools/go.mod golangci-lint config verify
    @go tool -modfile=tools/go.mod golangci-lint run --timeout=10m

# List every lint finding, also those from before new-from-rev in .golangci.yml
lint-all:
    @go tool -modfile=tools/go.mod golangci-lint run --timeout=10m --new-from-rev=

# Run tests
test:
    @echo "Running tests..."
    @go test ./...

# Run tests with the race detector and fail below the coverage floor
cover:
    @sh scripts/coverage.sh

# Run tests with coverage and write an HTML report, also below the coverage floor
test-coverage:
    @COVERAGE_MIN=0 sh scripts/coverage.sh
    @go tool cover -html=coverage.out -o coverage.html
    @echo "Coverage report generated: coverage.html"

# Measure the traffic that whole routers carry and drop; the comment of BenchmarkThroughput says how to read the results
bench:
    @go test -run '^$' -bench Throughput -count 5 .

# Run every fuzz target for 10s, or for FUZZTIME (`FUZZTIME=1m just fuzz`)
fuzz:
    @sh scripts/fuzz.sh

# Run go vet on the whole tree, for every supported platform
vet:
    @GOOS=linux go vet ./...
    @GOOS=windows go vet ./...
    @GOOS=darwin go vet ./...

# Report known vulnerabilities the code can reach, for every supported platform, with govulncheck pinned in tools/govulncheck/go.mod
vuln:
    @sh scripts/vuln.sh

# Check that every module is tidy and the module cache matches go.sum
modules:
    @sh scripts/check-modules.sh

# Build every package
build:
    @echo "Building..."
    @go build ./...

# Build the release binaries for every supported platform into cmd/mycoria/dist, as CI does
release:
    @sh scripts/build-release.sh

# Test the scripts that publish a release and choose the tags of its image, against a stub of gh
test-release-scripts:
    @sh scripts/test-release-scripts.sh

# Test the router on a real interface, on macOS only; needs root, so sudo may ask for the password
test-macos:
    @sh scripts/test-macos.sh

# Format the code with the formatters that lint checks, as .golangci.yml configures them
fmt:
    @echo "Formatting code..."
    @go tool -modfile=tools/go.mod golangci-lint fmt

# Tidy dependencies
tidy:
    @echo "Tidying dependencies..."
    @go mod tidy

# Clean build artifacts
clean:
    @echo "Cleaning..."
    @rm -rf coverage.out coverage.html cmd/mycoria/dist

# Run what CI runs, but the container image check and the tests on Windows and macOS, without changing files: lint (with the format check), vet, tests, fuzz smoke test, vulnerability scan, module checks, the tests of the release scripts and the release build
check: lint vet cover fuzz vuln modules test-release-scripts release
    @echo "All checks passed!"
