// Package apidocs exposes the canonical API contract to the installed server.
package apidocs

import _ "embed"

//go:embed openapi.yaml
var openAPIDocument string

// Document returns the canonical OpenAPI contract embedded at build time.
func Document() string {
	return openAPIDocument
}
