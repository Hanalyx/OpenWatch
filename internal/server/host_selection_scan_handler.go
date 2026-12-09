// Selected-host scan: POST /api/v1/hosts:scan.
//
// Spec: specs/api/host-selection-scan.spec.yaml.
package server

import (
	"net/http"

	"github.com/Hanalyx/openwatch/internal/server/api"
)

// PostHostsScan implements api.ServerInterface. Not implemented yet: it
// answers 501 so the contract compiles while its tests are recorded red.
func (h *handlers) PostHostsScan(w http.ResponseWriter, _ *http.Request, _ api.PostHostsScanParams) {
	writeError(w, http.StatusNotImplemented, "server.not_implemented", "server",
		"not implemented", false)
}
