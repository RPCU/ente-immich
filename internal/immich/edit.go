package immich

import (
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/RPCU/ente-immich/internal/library"
)

// maxIDs is the most assets one request changes.
const maxIDs = MaxPageSize

// assetEdit is Immich's UpdateAssetDto (and the fields of
// AssetBulkUpdateDto besides ids). isArchived is what older apps send.
type assetEdit struct {
	IDs              []string `json:"ids"`
	IsFavorite       *bool    `json:"isFavorite"`
	IsArchived       *bool    `json:"isArchived"`
	Visibility       *string  `json:"visibility"`
	DateTimeOriginal *string  `json:"dateTimeOriginal"`
	Latitude         *float64 `json:"latitude"`
	Longitude        *float64 `json:"longitude"`
	Description      *string  `json:"description"`
}

// edit turns the body into a library edit, or an error for the app.
func (e assetEdit) edit() (library.Edit, error) {
	var out library.Edit
	out.Archived = e.IsArchived
	if e.Visibility != nil {
		var archived bool
		switch *e.Visibility {
		case "archive":
			archived = true
		case "timeline":
		default:
			return out, errors.New("visibility must be timeline or archive (Ente's hidden and locked photos are not supported)")
		}
		out.Archived = &archived
	}
	if e.DateTimeOriginal != nil {
		t, zoned, err := parseDate(*e.DateTimeOriginal)
		if err != nil {
			return out, errors.New("dateTimeOriginal must be an ISO 8601 date")
		}
		out.Taken, out.Local = &t, t.Format("2006-01-02T15:04:05")
		if zoned {
			out.Offset = t.Format("-07:00")
		}
	}
	if (e.Latitude == nil) != (e.Longitude == nil) {
		return out, errors.New("latitude and longitude go together")
	}
	if e.Latitude != nil {
		if math.IsNaN(*e.Latitude) || math.IsNaN(*e.Longitude) || math.Abs(*e.Latitude) > 90 || math.Abs(*e.Longitude) > 180 {
			return out, errors.New("latitude or longitude is out of range")
		}
		out.Lat, out.Lng = e.Latitude, e.Longitude
	}
	out.Caption = e.Description
	return out, nil
}

// parseDate reads an ISO 8601 date; zoned says it had an offset (else it is
// read as UTC).
func parseDate(s string) (time.Time, bool, error) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true, nil
	}
	for _, layout := range []string{"2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, false, nil
		}
	}
	return time.Time{}, false, errors.New("bad date")
}

// parseAssetIDs reads asset ids; an unknown one is "not found".
func parseAssetIDs(ids []string) ([]int64, bool) {
	out := make([]int64, 0, len(ids))
	for _, s := range ids {
		id, ok := parseID(assetPrefix, s)
		if !ok {
			return nil, false
		}
		out = append(out, id)
	}
	return out, true
}

// writeFailed answers a failed write: 403 for someone else's photo or
// album, 404 for what the person can't see, else as any failure.
func (a *API) writeFailed(w http.ResponseWriter, r *http.Request, c caller, err error) {
	if errors.Is(err, library.ErrForbidden) {
		writeJSON(w, http.StatusForbidden, message("Only the owner can change this in Ente"))
		return
	}
	a.failure(r.Context(), w, c.link, err)
}

// applyEdit changes the photos: favourite first, then the details.
func (a *API) applyEdit(w http.ResponseWriter, r *http.Request, c caller, ids []int64, body assetEdit) bool {
	e, err := body.edit()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, message(err.Error()))
		return false
	}
	if body.IsFavorite != nil {
		if err := c.lib.SetFavorite(r.Context(), ids, *body.IsFavorite); err != nil {
			a.writeFailed(w, r, c, err)
			return false
		}
	}
	if !e.Empty() {
		if err := c.lib.EditPhotos(r.Context(), ids, e); err != nil {
			a.writeFailed(w, r, c, err)
			return false
		}
	}
	return true
}

// updateAsset is PUT /api/assets/{id}: favourite, archive, date, place,
// description. It answers the changed asset.
func (a *API) updateAsset(w http.ResponseWriter, r *http.Request, c caller) {
	if _, ok := a.photo(w, r, c); !ok {
		return
	}
	id, _ := parseID(assetPrefix, r.PathValue("id"))
	var body assetEdit
	if !decode(w, r, &body) || !a.applyEdit(w, r, c, []int64{id}, body) {
		return
	}
	a.asset(w, r, c)
}

// updateAssets is PUT /api/assets: the same changes to many assets.
func (a *API) updateAssets(w http.ResponseWriter, r *http.Request, c caller) {
	var body assetEdit
	if !decode(w, r, &body) {
		return
	}
	ids, ok := a.bulkIDs(w, body.IDs)
	if !ok || !a.applyEdit(w, r, c, ids, body) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) bulkIDs(w http.ResponseWriter, raw []string) ([]int64, bool) {
	if len(raw) == 0 || len(raw) > maxIDs {
		writeJSON(w, http.StatusBadRequest, message("ids must list 1 to 1000 assets"))
		return nil, false
	}
	ids, ok := parseAssetIDs(raw)
	if !ok {
		writeJSON(w, http.StatusNotFound, message("Not found"))
		return nil, false
	}
	return ids, true
}

// deleteAssets is DELETE /api/assets {ids, force}: the photos go to Ente's
// trash, where they can be restored. force is ignored: the bridge never
// deletes for good.
func (a *API) deleteAssets(w http.ResponseWriter, r *http.Request, c caller) {
	var body struct {
		IDs   []string `json:"ids"`
		Force bool     `json:"force"`
	}
	if !decode(w, r, &body) {
		return
	}
	ids, ok := a.bulkIDs(w, body.IDs)
	if !ok {
		return
	}
	if err := c.lib.Trash(r.Context(), ids); err != nil {
		a.writeFailed(w, r, c, err)
		return
	}
	a.log.Info("moved to trash", "sub", c.link.Subject, "count", len(ids), "force_ignored", body.Force)
	w.WriteHeader(http.StatusNoContent)
}
