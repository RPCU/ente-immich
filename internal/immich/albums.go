package immich

import (
	"net/http"
	"strconv"
)

// albums is GET /api/albums: the person's albums, or with ?shared=true the
// albums shared with them. ?assetId= keeps the albums holding that asset.
func (a *API) albums(w http.ResponseWriter, r *http.Request, c caller) {
	shared, _ := strconv.ParseBool(r.URL.Query().Get("shared"))
	var assetID int64
	if s := r.URL.Query().Get("assetId"); s != "" {
		id, ok := parseID(assetPrefix, s)
		if !ok {
			writeJSON(w, http.StatusOK, []Album{})
			return
		}
		assetID = id
	}
	var holding map[int64]bool
	if assetID != 0 {
		holding = c.lib.AlbumsOf(assetID)
	}
	out := []Album{}
	for _, info := range c.lib.Albums(shared) {
		if holding != nil && !holding[info.ID] {
			continue
		}
		out = append(out, ToAlbum(info, c.link.Email, nil))
	}
	writeJSON(w, http.StatusOK, out)
}

// album is GET /api/albums/{id}, with its assets unless ?withoutAssets=true.
func (a *API) album(w http.ResponseWriter, r *http.Request, c caller) {
	id, ok := parseID(albumPrefix, r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, message("Not found"))
		return
	}
	info, items, err := c.lib.Album(id)
	if err != nil {
		a.failure(r.Context(), w, c.link, err)
		return
	}
	if without, _ := strconv.ParseBool(r.URL.Query().Get("withoutAssets")); without {
		items = nil
	}
	writeJSON(w, http.StatusOK, ToAlbum(info, c.link.Email, items))
}

// albumStatistics is GET /api/albums/statistics.
func (a *API) albumStatistics(w http.ResponseWriter, _ *http.Request, c caller) {
	owned, shared, notShared := 0, 0, 0
	for _, info := range c.lib.Albums(false) {
		owned++
		if info.Shared {
			shared++
		} else {
			notShared++
		}
	}
	shared += len(c.lib.Albums(true))
	writeJSON(w, http.StatusOK, map[string]int{"owned": owned, "shared": shared, "notShared": notShared})
}
