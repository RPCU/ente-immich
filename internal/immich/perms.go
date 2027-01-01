package immich

import (
	"encoding/hex"
	"net/http"
	"slices"
	"time"

	"github.com/RPCU/ente-immich/internal/store"
)

// need is what a route requires: one of the key's permissions ("" = seeing,
// always allowed) and the Immich permission it stands for (named in the
// 403, and listed by GET /api/api-keys/me).
type need struct {
	perm   store.Perm
	immich string
}

// routePerms maps every authenticated route to its permission. Handler
// refuses to start with a route missing here (and a test checks it): add
// each new route's entry with the route. Immich names are those of Immich
// 2.0's Permission enum (server/src/enum.ts, checked against v2.0.0); ""
// where Immich's controller asks only for a login.
var routePerms = map[string]need{
	"GET /api/server/about":               {"", "server.about"},
	"GET /api/users/me":                   {"", "user.read"},
	"GET /api/api-keys/me":                {"", "apiKey.read"},
	"POST /api/search/metadata":           {"", "asset.read"},
	"POST /api/search/random":             {"", "asset.read"},
	"GET /api/timeline/buckets":           {"", "timeline.read"},
	"GET /api/timeline/bucket":            {"", "timeline.read"},
	"GET /api/assets/{id}":                {"", "asset.read"},
	"GET /api/assets/{id}/thumbnail":      {"", "asset.view"},
	"GET /api/assets/{id}/original":       {"", "asset.download"},
	"GET /api/assets/{id}/video/playback": {"", "asset.view"},
	"GET /api/albums":                     {"", "album.read"},
	"GET /api/albums/statistics":          {"", "album.statistics"},
	"GET /api/albums/{id}":                {"", "album.read"},
	"GET /api/map/markers":                {"", ""}, // Immich asks only for a login here
	"GET /api/people":                     {"", "person.read"},
	"POST /api/assets":                    {store.Upload, "asset.upload"},
	"POST /api/assets/bulk-upload-check":  {store.Upload, "asset.upload"},
	"POST /api/assets/exist":              {store.Upload, "asset.upload"},
	"PUT /api/assets/{id}":                {store.Change, "asset.update"},
	"PUT /api/assets":                     {store.Change, "asset.update"},
	"POST /api/albums":                    {store.Change, "album.create"},
	"PATCH /api/albums/{id}":              {store.Change, "album.update"},
	"DELETE /api/albums/{id}":             {store.Change, "album.delete"},
	"PUT /api/albums/{id}/assets":         {store.Change, "albumAsset.create"},
	"DELETE /api/albums/{id}/assets":      {store.Change, "albumAsset.delete"},
	"DELETE /api/assets":                  {store.Trash, "asset.delete"},
}

// forbidden answers like Immich when a key lacks a permission.
func forbidden(w http.ResponseWriter, n need) {
	writeJSON(w, http.StatusForbidden, map[string]any{
		"message":    "Missing required permission: " + n.immich,
		"error":      "Forbidden",
		"statusCode": http.StatusForbidden,
	})
}

// immichPerms lists the Immich permissions a set of ours covers.
func immichPerms(p store.Perms) []string {
	var out []string
	for _, n := range routePerms {
		if n.immich != "" && p.Has(n.perm) && !slices.Contains(out, n.immich) {
			out = append(out, n.immich)
		}
	}
	slices.Sort(out)
	return out
}

// apiKeyMe answers Immich's ApiKeyResponseDto for the caller's key: its id
// is UUID-shaped from the key's hash (already stored, reveals nothing).
func (a *API) apiKeyMe(w http.ResponseWriter, _ *http.Request, c caller) {
	h := hex.EncodeToString(c.link.KeyHash[:16])
	id := h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-8" + h[17:20] + "-" + h[20:32]
	writeJSON(w, http.StatusOK, map[string]any{
		"id":          id,
		"name":        "RPCU bridge",
		"createdAt":   c.link.Created.UTC().Format(time.RFC3339Nano),
		"updatedAt":   c.link.Created.UTC().Format(time.RFC3339Nano),
		"permissions": immichPerms(c.perms),
	})
}
