package api

import (
	"embed"
	"io/fs"
	"os"
	"strings"
)

// embeddedConsole contains the production Vite output staged by make
// build-web. Keeping it inside the server package makes installed binaries
// independent of the checkout and launch working directory.
//
//go:embed all:webdist
var embeddedConsole embed.FS

func consoleFileSystem() fs.FS {
	if override := strings.TrimSpace(os.Getenv("OVERWATCH_WEB_ROOT")); override != "" {
		return os.DirFS(override)
	}
	files, err := fs.Sub(embeddedConsole, "webdist")
	if err != nil {
		panic("embedded web console is unavailable: " + err.Error())
	}
	return files
}
