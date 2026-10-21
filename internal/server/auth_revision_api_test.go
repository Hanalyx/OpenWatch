package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Hanalyx/openwatch/internal/auth"
)

// @spec system-credential-protection
// @ac AC-75
func TestHostMaintenanceAndCredentialRevisionAPI(t *testing.T) {
	t.Run("system-credential-protection/AC-75", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		ctx := context.Background()
		host := createHostAPI(t, url, "revision-api", "production")
		id := host["id"].(string)
		for _, name := range []string{"auth_revision", "binding_version", "alias_ids", "classified_username"} {
			if _, ok := host[name]; ok {
				t.Fatalf("host metadata exposed %s", name)
			}
		}
		response := doReq(t, asRole(t, "PUT", url+"/api/v1/hosts/"+id+"/maintenance", auth.RoleAdmin, map[string]any{"enabled": true}))
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("maintenance status=%d", response.StatusCode)
		}
		var revision int64
		if err := pool.QueryRow(ctx, `SELECT auth_revision FROM hosts WHERE id=$1`, id).Scan(&revision); err != nil || revision != 1 {
			t.Fatalf("maintenance revision=%d: %v", revision, err)
		}
		response = doReq(t, asRole(t, "PATCH", url+"/api/v1/hosts/"+id, auth.RoleAdmin, map[string]any{"username": "override"}))
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("host patch status=%d", response.StatusCode)
		}
		if err := pool.QueryRow(ctx, `SELECT auth_revision FROM hosts WHERE id=$1`, id).Scan(&revision); err != nil || revision != 2 {
			t.Fatalf("account patch revision=%d: %v", revision, err)
		}
		response = doReq(t, asRole(t, "POST", url+"/api/v1/credentials", auth.RoleAdmin, map[string]any{"name": "revision API", "scope": "system", "username": "ops", "auth_method": "password", "password": "revision-api-password"}))
		defer response.Body.Close()
		if response.StatusCode != http.StatusCreated {
			t.Fatalf("credential create status=%d", response.StatusCode)
		}
		var metadata map[string]any
		if err := json.NewDecoder(response.Body).Decode(&metadata); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"auth_revision", "binding_version", "alias_ids", "encrypted_password", "password"} {
			if _, ok := metadata[name]; ok {
				t.Fatalf("credential metadata exposed %s", name)
			}
		}
		credID := metadata["id"].(string)
		response = doReq(t, asRole(t, "PATCH", url+"/api/v1/credentials/"+credID, auth.RoleAdmin, map[string]any{"username": "changed"}))
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("credential patch status=%d", response.StatusCode)
		}
		if err := pool.QueryRow(ctx, `SELECT auth_revision FROM credentials WHERE id=$1`, credID).Scan(&revision); err != nil || revision != 2 {
			t.Fatalf("credential patch revision=%d: %v", revision, err)
		}
	})
}
