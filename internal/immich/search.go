package immich

import (
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/RPCU/ente-immich/internal/library"
)

// searchBody is Immich's MetadataSearchDto / RandomSearchDto, the fields
// the bridge can answer. Unknown fields are ignored, like Immich does.
type searchBody struct {
	ID               string   `json:"id"`
	TakenAfter       string   `json:"takenAfter"`
	TakenBefore      string   `json:"takenBefore"`
	AlbumIDs         []string `json:"albumIds"`
	Type             string   `json:"type"`
	IsFavorite       *bool    `json:"isFavorite"`
	IsArchived       *bool    `json:"isArchived"`
	Visibility       string   `json:"visibility"`
	OriginalFileName string   `json:"originalFileName"`
	WithExif         *bool    `json:"withExif"`
	Order            string   `json:"order"`
	Size             int      `json:"size"`
	Page             flexInt  `json:"page"`
}

// flexInt is a number sent as a number or a numeric string.
type flexInt struct {
	n   int
	set bool
	bad bool
}

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "null" || s == "" {
		return nil
	}
	n, err := strconv.Atoi(s)
	f.n, f.set, f.bad = n, true, err != nil || n < 1 || n > maxPage
	return nil
}

func parseTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, true
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	t, err := time.Parse("2006-01-02", s)
	return t, err == nil
}

// query turns a search body into a library query; ok is false (and the
// answer written) for a bad filter.
func (b searchBody) query(w http.ResponseWriter) (library.Query, bool) {
	var q library.Query
	var ok1, ok2 bool
	q.After, ok1 = parseTime(b.TakenAfter)
	q.Before, ok2 = parseTime(b.TakenBefore)
	if !ok1 || !ok2 || b.Page.bad {
		writeJSON(w, http.StatusBadRequest, message("Invalid takenAfter, takenBefore or page"))
		return q, false
	}
	switch b.Visibility {
	case "timeline":
		q.Archived = new(false)
	case "archive":
		q.Archived = new(true)
	case "hidden", "locked":
		q.ID = -1 // Ente's hidden photos are never shared: nothing matches
	case "":
		q.Archived = b.IsArchived
	}
	switch strings.ToUpper(b.Type) {
	case "IMAGE":
		q.Video = new(false)
	case "VIDEO":
		q.Video = new(true)
	case "", "OTHER", "AUDIO":
	}
	q.Favorite = b.IsFavorite
	q.Name = b.OriginalFileName
	q.Desc = !strings.EqualFold(b.Order, "asc")
	if b.ID != "" && q.ID == 0 {
		id, ok := parseID(assetPrefix, b.ID)
		q.ID = -1
		if ok {
			q.ID = id
		}
	}
	// A set, of at most maxAlbumIDs.
	if len(b.AlbumIDs) > maxAlbumIDs {
		writeJSON(w, http.StatusBadRequest, message("Too many albumIds"))
		return q, false
	}
	for _, s := range b.AlbumIDs {
		id, ok := parseID(albumPrefix, s)
		if !ok {
			id = -1 // unknown album: matches nothing
		}
		q.AlbumIDs = append(q.AlbumIDs, id)
	}
	return q, true
}

// maxAlbumIDs and maxPage bound a search.
const (
	maxAlbumIDs = 100
	maxPage     = 1_000_000
)

func pageSize(n, fallback int) int {
	if n <= 0 {
		return fallback
	}
	return min(n, MaxPageSize)
}

// searchMetadata is POST /api/search/metadata.
func (a *API) searchMetadata(w http.ResponseWriter, r *http.Request, c caller) {
	var body searchBody
	if !decode(w, r, &body) {
		return
	}
	q, ok := body.query(w)
	if !ok {
		return
	}
	// Immich sorts newest first unless asked; Dawarich and TREK say "desc" or
	// nothing, so only an explicit "asc" flips it.
	withExif := body.WithExif == nil || *body.WithExif
	size := pageSize(body.Size, 250)
	page := 1
	if body.Page.set {
		page = body.Page.n
	}
	all := c.lib.Search(q)
	// Overflow-safe: a page past the end is an empty page.
	start, end := len(all), len(all)
	if page-1 < len(all)/size+1 {
		start = min((page-1)*size, len(all))
		end = min(start+size, len(all))
	}
	items := make([]Asset, 0, end-start)
	for _, it := range all[start:end] {
		items = append(items, ToAsset(it, withExif))
	}
	var next *string
	if end < len(all) {
		n := strconv.Itoa(page + 1)
		next = &n
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"assets": map[string]any{"total": len(items), "count": len(items), "items": items, "facets": []any{}, "nextPage": next},
		"albums": map[string]any{"total": 0, "count": 0, "items": []any{}, "facets": []any{}, "nextPage": nil},
	})
}

// searchRandom is POST /api/search/random: an array of assets.
func (a *API) searchRandom(w http.ResponseWriter, r *http.Request, c caller) {
	var body searchBody
	if !decode(w, r, &body) {
		return
	}
	q, ok := body.query(w)
	if !ok {
		return
	}
	if body.Visibility == "" && body.IsArchived == nil {
		q.Archived = new(false)
	}
	all := c.lib.Search(q)
	rand.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	all = all[:min(len(all), pageSize(body.Size, 250))]
	items := make([]Asset, 0, len(all))
	for _, it := range all {
		items = append(items, ToAsset(it, body.WithExif == nil || *body.WithExif))
	}
	writeJSON(w, http.StatusOK, items)
}
