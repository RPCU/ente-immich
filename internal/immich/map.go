package immich

import (
	"net/http"
	"strconv"
	"time"

	"github.com/RPCU/ente-immich/internal/library"
)

// mapMarkers is GET /api/map/markers: the located photos of the person's
// timeline. Filters: isArchived, isFavorite, fileCreatedAfter/Before.
func (a *API) mapMarkers(w http.ResponseWriter, r *http.Request, c caller) {
	v := r.URL.Query()
	q := library.Query{Located: true, Archived: new(false)}
	for name, dst := range map[string]**bool{"isFavorite": &q.Favorite, "isArchived": &q.Archived} {
		if s := v.Get(name); s != "" {
			b, err := strconv.ParseBool(s)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, message("Invalid "+name))
				return
			}
			if name == "isArchived" && b {
				*dst = nil // Immich: true includes archived photos
				continue
			}
			*dst = &b
		}
	}
	for name, dst := range map[string]*time.Time{"fileCreatedAfter": &q.After, "fileCreatedBefore": &q.Before} {
		t, ok := parseTime(v.Get(name))
		if !ok {
			writeJSON(w, http.StatusBadRequest, message("Invalid "+name))
			return
		}
		*dst = t
	}
	type marker struct {
		ID      string  `json:"id"`
		Lat     float64 `json:"lat"`
		Lon     float64 `json:"lon"`
		City    *string `json:"city"`
		State   *string `json:"state"`
		Country *string `json:"country"`
	}
	out := []marker{}
	for _, it := range c.lib.Search(q) {
		out = append(out, marker{ID: AssetID(it.ID), Lat: *it.Lat, Lon: *it.Lng})
	}
	writeJSON(w, http.StatusOK, out)
}

func assetInAlbum(asset, album int64) library.Query {
	return library.Query{ID: asset, AlbumIDs: []int64{album}}
}
