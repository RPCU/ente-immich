package immich

import (
	"encoding/json"
	"strings"
	"testing"
)

// The contract: each endpoint's answer for the fixture library, kept in
// testdata/*.json. A change shows as a diff; rewrite the files with
// `go test ./internal/immich -update` only when the change is meant.
func TestGoldenAnswers(t *testing.T) {
	f := setup(t)
	a, trip := AssetID(f.ids["a"]), AlbumID(f.albums["Trip"])
	for _, tc := range []struct {
		name, method, path string
		body               any
	}{
		{"server-version", "GET", "/api/server/version", nil},
		{"users-me", "GET", "/api/users/me", nil},
		// What Dawarich sends (app/services/immich/request_photos.rb).
		{"search-dawarich", "POST", "/api/search/metadata", map[string]any{
			"takenAfter": "2024-05-01T00:00:00.000Z", "takenBefore": "2024-05-31T23:59:59.999Z", "size": 1000, "page": 1,
			"order": "asc", "withExif": true, "isArchived": false, "visibility": "timeline",
		}},
		// What TREK sends for its picker and for a v3-style album.
		{"search-trek", "POST", "/api/search/metadata", map[string]any{
			"takenAfter": "2024-04-30T00:00:00.000Z", "takenBefore": "2024-06-02T23:59:59.999Z", "visibility": "timeline",
			"withExif": true, "order": "desc", "size": 50, "page": 1,
		}},
		{"search-album", "POST", "/api/search/metadata", map[string]any{"albumIds": []string{trip}, "withExif": true, "order": "desc", "size": 100, "page": 1}},
		{"search-favorites-without-exif", "POST", "/api/search/metadata", map[string]any{"isFavorite": true, "withExif": false}},
		{"asset", "GET", "/api/assets/" + a, nil},
		{"albums", "GET", "/api/albums", nil},
		{"albums-shared", "GET", "/api/albums?shared=true", nil},
		{"album", "GET", "/api/albums/" + trip, nil},
		{"album-without-assets", "GET", "/api/albums/" + trip + "?withoutAssets=true", nil},
		{"album-statistics", "GET", "/api/albums/statistics", nil},
		{"timeline-buckets", "GET", "/api/timeline/buckets", nil},
		{"timeline-bucket", "GET", "/api/timeline/bucket?timeBucket=2024-05-01T00:00:00.000Z", nil},
		{"map-markers", "GET", "/api/map/markers", nil},
		{"people", "GET", "/api/people", nil},
	} {
		res, body := f.do(t, tc.method, tc.path, f.keyAna, tc.body)
		if res.StatusCode != 200 {
			t.Errorf("%s: %d %s", tc.name, res.StatusCode, body)
			continue
		}
		golden(t, tc.name, body)
	}
}

// lookup follows a dotted path ("assets.items.0.exifInfo.latitude").
func lookup(v any, path string) (any, bool) {
	for _, part := range strings.Split(path, ".") {
		switch x := v.(type) {
		case map[string]any:
			var ok bool
			if v, ok = x[part]; !ok {
				return nil, false
			}
		case []any:
			i := 0
			for _, c := range part {
				i = i*10 + int(c-'0')
			}
			if i >= len(x) {
				return nil, false
			}
			v = x[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// TestClientsFields lists the fields Dawarich and TREK read, so removing or
// renaming one fails here by name, whatever the golden files say.
func TestClientsFields(t *testing.T) {
	f := setup(t)
	trip := AlbumID(f.albums["Trip"])
	for _, tc := range []struct {
		client, method, path string
		body                 any
		fields               []string
	}{
		{"dawarich", "POST", "/api/search/metadata", map[string]any{"visibility": "timeline", "withExif": true, "size": 1000, "page": 1}, []string{
			"assets.items.0.id", "assets.items.0.type", "assets.items.0.originalFileName", "assets.items.0.fileCreatedAt",
			"assets.items.0.localDateTime", "assets.items.0.exifInfo.latitude", "assets.items.0.exifInfo.longitude",
			"assets.items.0.exifInfo.dateTimeOriginal", "assets.items.0.exifInfo.city", "assets.items.0.exifInfo.state",
			"assets.items.0.exifInfo.country", "assets.items.0.exifInfo.orientation", "assets.nextPage",
		}},
		{"trek", "POST", "/api/search/metadata", map[string]any{"visibility": "timeline", "withExif": true, "order": "desc"}, []string{
			"assets.items.0.id", "assets.items.0.fileCreatedAt", "assets.items.0.localDateTime", "assets.items.0.visibility",
			"assets.items.0.type", "assets.items.0.exifInfo.city", "assets.items.0.exifInfo.country",
			"assets.items.0.exifInfo.latitude", "assets.items.0.exifInfo.longitude",
		}},
		{"trek", "GET", "/api/assets/" + AssetID(f.ids["a"]), nil, []string{
			"id", "fileCreatedAt", "type", "originalFileName", "exifInfo.exifImageWidth", "exifInfo.exifImageHeight",
			"exifInfo.make", "exifInfo.model", "exifInfo.lensModel", "exifInfo.focalLength", "exifInfo.fNumber",
			"exifInfo.exposureTime", "exifInfo.iso", "exifInfo.city", "exifInfo.state", "exifInfo.country",
			"exifInfo.latitude", "exifInfo.longitude", "exifInfo.fileSizeInByte",
		}},
		{"trek", "GET", "/api/albums?shared=true", nil, []string{
			"0.id", "0.albumName", "0.assetCount", "0.startDate", "0.endDate", "0.albumThumbnailAssetId", "0.shared",
		}},
		{"trek", "GET", "/api/albums/" + trip, nil, []string{"assets.0.id", "assets.0.exifInfo.city"}},
		{"trek", "GET", "/api/users/me", nil, []string{"name", "email"}},
		{"trek", "GET", "/api/timeline/buckets", nil, []string{"0.timeBucket", "0.count"}},
	} {
		_, body := f.do(t, tc.method, tc.path, f.keyAna, tc.body)
		var v any
		_ = json.Unmarshal(body, &v)
		for _, field := range tc.fields {
			if _, ok := lookup(v, field); !ok {
				t.Errorf("%s reads %s from %s %s: missing in %s", tc.client, field, tc.method, tc.path, body)
			}
		}
	}
}
