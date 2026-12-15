package api

import (
	"context"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"
)

var (
	versionOnce sync.Once
	versionStr  = "unknown"
)

// version reports the deployed git revision; the binary runs from the release checkout.
func (s *Server) version(w http.ResponseWriter, r *http.Request) {
	versionOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "git", "rev-parse", "--short", "HEAD").Output()
		if err == nil {
			versionStr = strings.TrimSpace(string(out))
		}
	})
	writeJSON(w, map[string]string{"version": versionStr})
}
