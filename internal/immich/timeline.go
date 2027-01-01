package immich

import (
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/RPCU/ente-immich/internal/library"
)

// timelineQuery reads the filters the timeline endpoints share:
// albumId, isFavorite, isArchived, visibility, order.
func timelineQuery(w http.ResponseWriter, r *http.Request) (library.Query, bool) {
	v := r.URL.Query()
	q := library.Query{Desc: v.Get("order") != "asc", Archived: new(false)}
	for name, dst := range map[string]**bool{"isFavorite": &q.Favorite, "isArchived": &q.Archived} {
		if s := v.Get(name); s != "" {
			b, err := strconv.ParseBool(s)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, message("Invalid "+name))
				return q, false
			}
			*dst = &b
		}
	}
	switch v.Get("visibility") {
	case "timeline":
		q.Archived = new(false)
	case "archive":
		q.Archived = new(true)
	case "hidden", "locked":
		q.ID = -1
	}
	if s := v.Get("albumId"); s != "" {
		id, ok := parseID(albumPrefix, s)
		if !ok {
			id = -1
		}
		q.AlbumIDs, q.Archived = []int64{id}, nil
	}
	return q, true
}

// month is the first instant of the photo's month on its local clock, which
// is how Immich buckets its timeline.
func month(it library.Item) time.Time {
	t := it.LocalTime()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// timeBuckets is GET /api/timeline/buckets: photo counts per month.
func (a *API) timeBuckets(w http.ResponseWriter, r *http.Request, c caller) {
	q, ok := timelineQuery(w, r)
	if !ok {
		return
	}
	type bucket struct {
		TimeBucket string `json:"timeBucket"`
		Count      int    `json:"count"`
	}
	out := []bucket{}
	for _, it := range c.lib.Search(q) {
		// Immich sends the month's first day as a bare date ("2026-12-01").
		m := month(it).Format(time.DateOnly)
		if n := len(out); n > 0 && out[n-1].TimeBucket == m {
			out[n-1].Count++
			continue
		}
		out = append(out, bucket{TimeBucket: m, Count: 1})
	}
	// Local months can interleave around month ends: merge repeats.
	merged := out[:0]
	seen := map[string]int{}
	for _, b := range out {
		if i, ok := seen[b.TimeBucket]; ok {
			merged[i].Count += b.Count
			continue
		}
		seen[b.TimeBucket] = len(merged)
		merged = append(merged, b)
	}
	writeJSON(w, http.StatusOK, merged)
}

// timeBucket is GET /api/timeline/bucket?timeBucket=…: one month's photos in
// Immich's columnar format (1.133 and later), one array per field.
func (a *API) timeBucket(w http.ResponseWriter, r *http.Request, c caller) {
	q, ok := timelineQuery(w, r)
	if !ok {
		return
	}
	raw := r.URL.Query().Get("timeBucket")
	want, err := time.Parse("2006-01", raw[:min(len(raw), 7)])
	if err != nil {
		writeJSON(w, http.StatusBadRequest, message("Invalid timeBucket"))
		return
	}
	type column = []any
	cols := map[string]column{}
	names := []string{
		"id", "ownerId", "ratio", "isFavorite", "visibility", "isTrashed", "isImage", "thumbhash", "fileCreatedAt",
		"localOffsetHours", "duration", "projectionType", "livePhotoVideoId", "city", "country", "latitude", "longitude",
	}
	for _, n := range names {
		cols[n] = column{}
	}
	for _, it := range c.lib.Search(q) {
		if !month(it).Equal(want) {
			continue
		}
		asset := ToAsset(it, false)
		ratio := 1.0
		if it.Width > 0 && it.Height > 0 {
			ratio = math.Round(float64(it.Width)/float64(it.Height)*1000) / 1000
		}
		var dur, lat, lng any
		if it.Video() {
			dur = asset.Duration
		}
		if it.Lat != nil {
			lat, lng = *it.Lat, *it.Lng
		}
		row := map[string]any{
			"id": asset.ID, "ownerId": asset.OwnerID, "ratio": ratio, "isFavorite": asset.IsFavorite, "visibility": asset.Visibility,
			"isTrashed": false, "isImage": !it.Video(), "thumbhash": nil, "fileCreatedAt": asset.FileCreatedAt,
			"localOffsetHours": it.LocalTime().Sub(it.Taken).Hours(), "duration": dur, "projectionType": nil,
			"livePhotoVideoId": nil, "city": nil, "country": nil, "latitude": lat, "longitude": lng,
		}
		for _, n := range names {
			cols[n] = append(cols[n], row[n])
		}
	}
	writeJSON(w, http.StatusOK, cols)
}
