// Module file for the Yaegi test in ./internal/yaegi.
// The Traefik Plugin Catalog rejects a plugin that has Yaegi in go.mod (#331).
// Use it with: go test -modfile=go.yaegi.mod ./internal/yaegi
module github.com/tomMoulard/fail2ban

go 1.27.1

require (
	github.com/stretchr/testify v1.12.1
	github.com/traefik/yaegi v0.16.3
	golang.org/x/net v0.63.0
)

require go.yaml.in/yaml/v3 v3.0.5 // indirect
