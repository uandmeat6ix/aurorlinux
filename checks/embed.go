// Package checks embeds the built-in YAML check catalog into the binary.
package checks

import "embed"

//go:embed common linux darwin
var FS embed.FS
