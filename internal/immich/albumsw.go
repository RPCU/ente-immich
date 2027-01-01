package immich

import (
	"net/http"
	"strings"

	"github.com/RPCU/ente-immich/internal/library"
)

// maxAlbumName bounds an album's name and maxDescription its description
// (Ente's web app allows descriptions of 1000 graphemes).
const (
	maxAlbumName   = 512
	maxDescription = 4000
)

// albumBody is Immich's CreateAlbumDto and UpdateAlbumDto (what Ente can
// keep of them).
type albumBody struct {
	AlbumName   *string  `json:"albumName"`
	Description *string  `json:"description"`
	AssetIDs    []string `json:"assetIds"`
	AlbumUsers  []any    `json:"albumUsers"`
}

func (b albumBody) problem() string {
	switch {
	case b.AlbumName != nil && (strings.TrimSpace(*b.AlbumName) == "" || len(*b.AlbumName) > maxAlbumName):
		return "albumName must be 1 to 512 characters"
	case b.Description != nil && len(*b.Description) > maxDescription:
		return "description is too long"
	case len(b.AlbumUsers) > 0:
		return "sharing albums is done in RPCU Photos, not through the bridge"
	case len(b.AssetIDs) > maxIDs:
		return "assetIds must list at most 1000 assets"
	}
	return ""
}

// albumResults is Immich's BulkIdResponseDto list.
func albumResults(results []library.Result) []map[string]any {
	out := make([]map[string]any, 0, len(results))
	for _, r := range results {
		item := map[string]any{"id": AssetID(r.ID), "success": r.Reason == ""}
		if r.Reason != "" {
			item["error"] = r.Reason
		}
		out = append(out, item)
	}
	return out
}

// createAlbum is POST /api/albums: a new album, with its description and
// photos (the person's own; others are refused one by one).
func (a *API) createAlbum(w http.ResponseWriter, r *http.Request, c caller) {
	var body albumBody
	if !decode(w, r, &body) {
		return
	}
	if body.AlbumName == nil {
		writeJSON(w, http.StatusBadRequest, message("albumName is required"))
		return
	}
	if p := body.problem(); p != "" {
		writeJSON(w, http.StatusBadRequest, message(p))
		return
	}
	ids := looseIDs(body.AssetIDs)
	description := ""
	if body.Description != nil {
		description = *body.Description
	}
	id, _, err := c.lib.CreateAlbum(r.Context(), strings.TrimSpace(*body.AlbumName), description, ids)
	if err != nil {
		a.writeFailed(w, r, c, err)
		return
	}
	a.answerAlbum(w, r, c, id, http.StatusCreated)
}

func (a *API) answerAlbum(w http.ResponseWriter, r *http.Request, c caller, id int64, status int) {
	info, items, err := c.lib.Album(id)
	if err != nil {
		a.failure(r.Context(), w, c.link, err)
		return
	}
	writeJSON(w, status, ToAlbum(info, c.link.Email, items))
}

func albumParam(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, ok := parseID(albumPrefix, r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, message("Not found"))
	}
	return id, ok
}

// updateAlbum is PATCH /api/albums/{id}: name and description.
func (a *API) updateAlbum(w http.ResponseWriter, r *http.Request, c caller) {
	id, ok := albumParam(w, r)
	if !ok {
		return
	}
	var body albumBody
	if !decode(w, r, &body) {
		return
	}
	if p := body.problem(); p != "" {
		writeJSON(w, http.StatusBadRequest, message(p))
		return
	}
	if body.AlbumName != nil {
		name := strings.TrimSpace(*body.AlbumName)
		body.AlbumName = &name
	}
	if err := c.lib.UpdateAlbum(r.Context(), id, body.AlbumName, body.Description); err != nil {
		a.writeFailed(w, r, c, err)
		return
	}
	a.answerAlbum(w, r, c, id, http.StatusOK)
}

// deleteAlbum is DELETE /api/albums/{id}: the album goes, its photos stay.
func (a *API) deleteAlbum(w http.ResponseWriter, r *http.Request, c caller) {
	id, ok := albumParam(w, r)
	if !ok {
		return
	}
	if err := c.lib.DeleteAlbum(r.Context(), id); err != nil {
		a.writeFailed(w, r, c, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// albumAssets is PUT (add) and DELETE (remove) /api/albums/{id}/assets
// {ids}, answering each asset's outcome.
func (a *API) albumAssets(w http.ResponseWriter, r *http.Request, c caller) {
	id, ok := albumParam(w, r)
	if !ok {
		return
	}
	var body struct {
		IDs []string `json:"ids"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.IDs) == 0 || len(body.IDs) > maxIDs {
		writeJSON(w, http.StatusBadRequest, message("ids must list 1 to 1000 assets"))
		return
	}
	ids := looseIDs(body.IDs)
	var results []library.Result
	var err error
	if r.Method == http.MethodPut {
		results, err = c.lib.AddToAlbum(r.Context(), id, ids)
	} else {
		results, err = c.lib.RemoveFromAlbum(r.Context(), id, ids)
	}
	if err != nil {
		a.writeFailed(w, r, c, err)
		return
	}
	out := albumResults(results)
	for i, s := range body.IDs {
		out[i]["id"] = s // as the app sent it
	}
	writeJSON(w, http.StatusOK, out)
}

// looseIDs reads asset ids for album changes: one that isn't ours at all
// becomes 0, which the library answers "not found".
func looseIDs(raw []string) []int64 {
	ids := make([]int64, 0, len(raw))
	for _, s := range raw {
		n, _ := parseID(assetPrefix, s)
		ids = append(ids, n)
	}
	return ids
}
