// Package web embeds the page template and its assets into the binary.
package web

import "embed"

// FS holds the template and the static assets.
//
//go:embed templates static
var FS embed.FS
