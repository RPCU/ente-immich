package immich

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image/jpeg"
	"io"
	"math/rand/v2"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/fakemuseum"
)

// uploadFile posts a file to /api/assets like Immich apps do.
func (f *fixture) uploadFile(t *testing.T, key, name string, content []byte, fields map[string]string) (*http.Response, uploadResponse) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range map[string]string{
		"deviceAssetId": "dev-" + name, "deviceId": "phone", "fileCreatedAt": "2024-02-03T04:05:06.000Z",
		"fileModifiedAt": "2024-02-03T04:05:06.000Z", "isFavorite": "false",
	} {
		if _, ok := fields[k]; !ok {
			_ = mw.WriteField(k, v)
		}
	}
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("assetData", name)
	_, _ = fw.Write(content)
	_ = mw.Close()
	req, _ := http.NewRequest("POST", f.srv.URL+"/api/assets", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("x-api-key", key)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out uploadResponse
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res, out
}

func (f *fixture) getAsset(t *testing.T, key, id string) (int, Asset) {
	t.Helper()
	res, body := f.do(t, "GET", "/api/assets/"+id, key, nil)
	var a Asset
	_ = json.Unmarshal(body, &a)
	return res.StatusCode, a
}

func countCalls(calls []string, prefix string) int {
	n := 0
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// noPermanentDeletes checks the bridge never asked museum to delete for good.
func noPermanentDeletes(t *testing.T, m *fakemuseum.Museum) {
	t.Helper()
	for _, c := range m.Calls() {
		if strings.Contains(c, "/trash/delete") || strings.Contains(c, "/trash/empty") || strings.HasPrefix(c, "DELETE /files") {
			t.Errorf("permanent delete: %s", c)
		}
	}
}

func TestUploadEndToEnd(t *testing.T) {
	f := setup(t)
	photo := fakemuseum.JPEG(1200, 800, true)
	res, up := f.uploadFile(t, f.keyAna, "IMG_1.jpg", photo, nil)
	if res.StatusCode != http.StatusCreated || up.Status != "created" || up.ID == "" {
		t.Fatalf("%d %+v", res.StatusCode, up)
	}
	code, a := f.getAsset(t, f.keyAna, up.ID)
	if code != 200 || a.OriginalFileName != "IMG_1.jpg" || a.Type != "IMAGE" || a.ExifInfo == nil {
		t.Fatalf("%d %+v", code, a)
	}
	// The EXIF date (with its offset) wins over fileCreatedAt; the place
	// comes from EXIF.
	if a.FileCreatedAt != "2023-07-14T16:30:00.000Z" || a.LocalDateTime != "2023-07-14T18:30:00.000Z" ||
		a.ExifInfo.Latitude == nil || *a.ExifInfo.Latitude != 35.5 || *a.ExifInfo.Longitude != 139.25 ||
		a.ExifInfo.ExifImageWidth == nil || *a.ExifInfo.ExifImageWidth != 1200 {
		t.Errorf("metadata: %s %s %+v", a.FileCreatedAt, a.LocalDateTime, a.ExifInfo)
	}
	// The original reads back as sent, the thumbnail is a small JPEG.
	if res, body := f.do(t, "GET", "/api/assets/"+up.ID+"/original", f.keyAna, nil); res.StatusCode != 200 || !bytes.Equal(body, photo) {
		t.Errorf("original: %d, %d bytes", res.StatusCode, len(body))
	}
	res, thumb := f.do(t, "GET", "/api/assets/"+up.ID+"/thumbnail", f.keyAna, nil)
	if cfg, err := jpeg.DecodeConfig(bytes.NewReader(thumb)); res.StatusCode != 200 || err != nil || cfg.Width != 720 || cfg.Height != 480 {
		t.Errorf("thumbnail: %d %+v %v", res.StatusCode, cfg, err)
	}
	// It went to a new Uncategorized collection; nothing in storage is clear.
	calls := f.m.Calls()
	if countCalls(calls, "POST /files/upload-url") != 2 || countCalls(calls, "POST /files") != 3 || countCalls(calls, "POST /collections") != 1 {
		t.Errorf("calls: %v", calls)
	}
	for _, obj := range f.m.Uploaded() {
		if bytes.Contains(obj, photo[:64]) || bytes.Contains(obj, []byte("IMG_1")) {
			t.Error("an uploaded object is not encrypted")
		}
	}
	// The same content again is a duplicate, uploaded nowhere.
	before := len(f.m.Uploaded())
	res, dup := f.uploadFile(t, f.keyAna, "copy.jpg", photo, nil)
	if res.StatusCode != http.StatusOK || dup.Status != "duplicate" || dup.ID != up.ID || len(f.m.Uploaded()) != before {
		t.Errorf("duplicate: %d %+v", res.StatusCode, dup)
	}
	// Bo uploading the same photo gets his own copy.
	if res, other := f.uploadFile(t, f.keyBo, "IMG_1.jpg", photo, nil); res.StatusCode != 201 || other.ID == up.ID {
		t.Errorf("bo: %d %+v", res.StatusCode, other)
	}
	noPermanentDeletes(t, f.m)
}

// A hidden photo is never revealed: uploading its content again makes a new
// copy instead of answering "duplicate" with the hidden photo's id.
func TestUploadDuplicateOfHiddenPhoto(t *testing.T) {
	f := setup(t)
	res, up := f.uploadFile(t, f.keyAna, "again.jpg", hiddenPhoto, nil)
	if res.StatusCode != http.StatusCreated || up.Status != "created" || up.ID == AssetID(f.ids["h"]) {
		t.Fatalf("%d %+v (hidden id %s)", res.StatusCode, up, AssetID(f.ids["h"]))
	}
}

func TestUploadLargeVideoFavoriteArchived(t *testing.T) {
	f := setup(t)
	video := make([]byte, 9<<20+123) // three chunks
	r := rand.New(rand.NewPCG(1, 2))
	for i := range video {
		video[i] = byte(r.Uint32())
	}
	res, up := f.uploadFile(
		t,
		f.keyAna,
		"clip.mp4",
		video,
		map[string]string{"isFavorite": "true", "visibility": "archive", "fileCreatedAt": "2022-01-02T03:04:05+01:00"},
	)
	if res.StatusCode != 201 {
		t.Fatalf("%d", res.StatusCode)
	}
	_, a := f.getAsset(t, f.keyAna, up.ID)
	if a.Type != "VIDEO" || !a.IsFavorite || !a.IsArchived || a.FileCreatedAt != "2022-01-02T02:04:05.000Z" {
		t.Errorf("%+v", a)
	}
	if res, body := f.do(t, "GET", "/api/assets/"+up.ID+"/original", f.keyAna, nil); res.StatusCode != 200 || !bytes.Equal(body, video) {
		t.Errorf("original: %d, %d bytes", res.StatusCode, len(body))
	}
	// A video gets the placeholder thumbnail.
	if res, thumb := f.do(t, "GET", "/api/assets/"+up.ID+"/thumbnail", f.keyAna, nil); res.StatusCode != 200 || len(thumb) == 0 {
		t.Errorf("thumbnail: %d", res.StatusCode)
	}
}

func TestUploadLimits(t *testing.T) {
	f := setup(t)
	f.api.maxUpload = 1 << 20
	if res, _ := f.uploadFile(t, f.keyAna, "big.jpg", make([]byte, 2<<20), nil); res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("too large: %d", res.StatusCode)
	}
	if res, _ := f.uploadFile(t, f.keyAna, "empty.jpg", nil, nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("empty: %d", res.StatusCode)
	}
	if res, _ := f.uploadFile(t, f.keyAna, "x.jpg", []byte("x"), map[string]string{"visibility": "locked"}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("locked: %d", res.StatusCode)
	}
	if res, _ := f.do(t, "POST", "/api/assets", f.keyAna, map[string]any{}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("not multipart: %d", res.StatusCode)
	}
	// Past the per-key cap, that key waits; others don't.
	f.api.uploading["sub-ana"] = uploadsPerKey
	if res, _ := f.uploadFile(t, f.keyAna, "y.jpg", []byte("y"), nil); res.StatusCode != http.StatusTooManyRequests {
		t.Errorf("per key: %d", res.StatusCode)
	}
	if res, _ := f.uploadFile(t, f.keyBo, "y.jpg", []byte("y"), nil); res.StatusCode != http.StatusCreated {
		t.Errorf("bo: %d", res.StatusCode)
	}
	// No key, no upload.
	if res, _ := f.uploadFile(t, "", "z.jpg", []byte("z"), nil); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("no key: %d", res.StatusCode)
	}
	if len(f.m.Uploaded()) != 2 { // bo's file and thumbnail only
		t.Errorf("uploads: %d", len(f.m.Uploaded()))
	}
}

func TestFavoriteArchiveAndEdit(t *testing.T) {
	f := setup(t)
	a := AssetID(f.ids["a"])
	put := func(body map[string]any) Asset {
		t.Helper()
		res, b := f.do(t, "PUT", "/api/assets/"+a, f.keyAna, body)
		var out Asset
		if res.StatusCode != 200 || json.Unmarshal(b, &out) != nil {
			t.Fatalf("%v: %d %s", body, res.StatusCode, b)
		}
		return out
	}
	if got := put(map[string]any{"isFavorite": false}); got.IsFavorite {
		t.Error("still a favourite")
	}
	if got := put(map[string]any{"isFavorite": true}); !got.IsFavorite {
		t.Error("not a favourite")
	}
	if got := put(map[string]any{"visibility": "archive"}); !got.IsArchived || got.Visibility != "archive" {
		t.Errorf("archive: %+v", got)
	}
	if priv, _ := f.m.FileMagic(f.ids["a"], false); priv["visibility"] != float64(ente.VisibilityArchived) {
		t.Errorf("private magic: %v", priv)
	}
	if got := put(map[string]any{"isArchived": false}); got.IsArchived {
		t.Error("still archived")
	}
	got := put(map[string]any{"dateTimeOriginal": "2020-01-02T03:04:05.000+09:00", "latitude": 10.5, "longitude": -20.25, "description": "Edited"})
	if got.FileCreatedAt != "2020-01-01T18:04:05.000Z" || got.LocalDateTime != "2020-01-02T03:04:05.000Z" ||
		*got.ExifInfo.Latitude != 10.5 || *got.ExifInfo.Longitude != -20.25 || got.ExifInfo.Description != "Edited" {
		t.Errorf("edit: %s %s %+v", got.FileCreatedAt, got.LocalDateTime, got.ExifInfo)
	}
	pub, version := f.m.FileMagic(f.ids["a"], true)
	if pub["caption"] != "Edited" || pub["offsetTime"] != "+09:00" || pub["w"] != float64(4000) || version != 2 {
		t.Errorf("public magic v%d: %v", version, pub)
	}
	// Another app changed it meanwhile: refetched and retried once.
	f.m.BumpMagic(f.ids["a"], true)
	before := countCalls(f.m.Calls(), "PUT /files/public-magic-metadata")
	if got := put(map[string]any{"description": "Again"}); got.ExifInfo.Description != "Again" {
		t.Error("retry did not apply")
	}
	if n := countCalls(f.m.Calls(), "PUT /files/public-magic-metadata") - before; n != 2 {
		t.Errorf("tries: %d", n)
	}
	// Bulk: both become favourites.
	b := AssetID(f.ids["b"])
	if res, body := f.do(t, "PUT", "/api/assets", f.keyAna, map[string]any{"ids": []string{a, b}, "isFavorite": true}); res.StatusCode != 204 {
		t.Fatalf("bulk: %d %s", res.StatusCode, body)
	}
	if _, got := f.getAsset(t, f.keyAna, b); !got.IsFavorite {
		t.Error("bulk favourite")
	}
	for _, bad := range []map[string]any{
		{"visibility": "locked"}, {"latitude": 91.0, "longitude": 0.0}, {"latitude": 1.0}, {"dateTimeOriginal": "yesterday"},
	} {
		if res, _ := f.do(t, "PUT", "/api/assets/"+a, f.keyAna, bad); res.StatusCode != 400 {
			t.Errorf("%v: %d", bad, res.StatusCode)
		}
	}
	noPermanentDeletes(t, f.m)
}

func TestDeleteOnlyTrashes(t *testing.T) {
	f := setup(t)
	b := AssetID(f.ids["b"])
	if res, body := f.do(t, "DELETE", "/api/assets", f.keyAna, map[string]any{"ids": []string{b}, "force": true}); res.StatusCode != 204 {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	if !f.m.Trashed(f.ids["b"]) {
		t.Error("not in the trash")
	}
	if code, _ := f.getAsset(t, f.keyAna, b); code != 404 {
		t.Errorf("still listed: %d", code)
	}
	if countCalls(f.m.Calls(), "POST /files/trash") != 1 {
		t.Errorf("calls: %v", f.m.Calls())
	}
	noPermanentDeletes(t, f.m)
	// Emptying the trash is not something the API does.
	for _, p := range [][2]string{{"POST", "/api/trash/empty"}, {"POST", "/api/trash/restore"}, {"DELETE", "/api/albums"}, {"DELETE", "/api/assets/" + b}} {
		if res, _ := f.do(t, p[0], p[1], f.keyAna, map[string]any{}); res.StatusCode != 404 {
			t.Errorf("%s %s: %d", p[0], p[1], res.StatusCode)
		}
	}
	noPermanentDeletes(t, f.m)
}

// Every write on someone else's photo or album: 404 when they can't see
// it, 403 when they see it but it isn't theirs.
func TestWritesStayInTheCallersLibrary(t *testing.T) {
	f := setup(t)
	a, camera := AssetID(f.ids["a"]), AlbumID(f.albums["Camera"])
	before := len(f.m.Calls())
	for _, r := range []struct {
		method, path string
		body         any
	}{
		{"PUT", "/api/assets/" + a, map[string]any{"isFavorite": true}},
		{"PUT", "/api/assets", map[string]any{"ids": []string{a}, "isFavorite": true}},
		{"PUT", "/api/assets", map[string]any{"ids": []string{a}, "description": "x"}},
		{"DELETE", "/api/assets", map[string]any{"ids": []string{a}}},
		{"PATCH", "/api/albums/" + camera, map[string]any{"albumName": "Mine"}},
		{"DELETE", "/api/albums/" + camera, nil},
		{"PUT", "/api/albums/" + camera + "/assets", map[string]any{"ids": []string{a}}},
		{"DELETE", "/api/albums/" + camera + "/assets", map[string]any{"ids": []string{a}}},
	} {
		if res, body := f.do(t, r.method, r.path, f.keyBo, r.body); res.StatusCode != 404 {
			t.Errorf("bo %s %s: %d %s", r.method, r.path, res.StatusCode, body)
		}
	}
	for _, c := range f.m.Calls()[before:] {
		if !strings.HasPrefix(c, "GET ") {
			t.Errorf("a refused write reached museum: %s", c)
		}
	}
	// Ana sees bo's photo in the album he shares, but it isn't hers.
	bo := AssetID(f.ids["bo"])
	for _, r := range []struct {
		method, path string
		body         any
	}{
		{"PUT", "/api/assets/" + bo, map[string]any{"description": "mine"}},
		{"PUT", "/api/assets", map[string]any{"ids": []string{a, bo}, "isFavorite": true}},
		{"DELETE", "/api/assets", map[string]any{"ids": []string{bo}}},
		{"PATCH", "/api/albums/" + AlbumID(f.albums["Trip"]), map[string]any{"albumName": "Mine"}},
		{"DELETE", "/api/albums/" + AlbumID(f.albums["Trip"]), nil},
		{"PUT", "/api/albums/" + AlbumID(f.albums["Trip"]) + "/assets", map[string]any{"ids": []string{a}}},
	} {
		if res, body := f.do(t, r.method, r.path, f.keyAna, r.body); res.StatusCode != 403 {
			t.Errorf("ana %s %s: %d %s", r.method, r.path, res.StatusCode, body)
		}
	}
	// Hidden photos can't be changed either.
	if res, _ := f.do(t, "PUT", "/api/assets/"+AssetID(f.ids["h"]), f.keyAna, map[string]any{"isFavorite": true}); res.StatusCode != 404 {
		t.Errorf("hidden: %d", res.StatusCode)
	}
	if res, _ := f.do(t, "PUT", "/api/assets", f.keyAna, map[string]any{"ids": []string{"nope"}, "isFavorite": true}); res.StatusCode != 404 {
		t.Errorf("bad id: %d", res.StatusCode)
	}
}

func albumResultsOf(t *testing.T, body []byte) map[string]string {
	t.Helper()
	var out []struct {
		ID      string `json:"id"`
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("%s", body)
	}
	m := map[string]string{}
	for _, r := range out {
		if r.Success {
			m[r.ID] = "ok"
		} else {
			m[r.ID] = r.Error
		}
	}
	return m
}

func TestAlbumWrites(t *testing.T) {
	f := setup(t)
	a, b, c, bo := AssetID(f.ids["a"]), AssetID(f.ids["b"]), AssetID(f.ids["c"]), AssetID(f.ids["bo"])
	res, body := f.do(t, "POST", "/api/albums", f.keyAna, map[string]any{
		"albumName": " Summer ", "description": "Beach", "assetIds": []string{a, c, bo, "nope"},
	})
	var album Album
	if res.StatusCode != 201 || json.Unmarshal(body, &album) != nil {
		t.Fatalf("create: %d %s", res.StatusCode, body)
	}
	if album.AlbumName != "Summer" || album.Description != "Beach" || album.AssetCount != 2 {
		t.Errorf("created: %+v", album)
	}
	id := album.ID
	res, body = f.do(t, "PATCH", "/api/albums/"+id, f.keyAna, map[string]any{"albumName": "Summer 24", "description": "Sea"})
	if res.StatusCode != 200 || json.Unmarshal(body, &album) != nil || album.AlbumName != "Summer 24" || album.Description != "Sea" {
		t.Errorf("rename: %d %s", res.StatusCode, body)
	}
	res, body = f.do(t, "PUT", "/api/albums/"+id+"/assets", f.keyAna, map[string]any{"ids": []string{b, a, bo, "nope"}})
	if got := albumResultsOf(
		t,
		body,
	); res.StatusCode != 200 || got[b] != "ok" || got[a] != "duplicate" || got[bo] != "no_permission" ||
		got["nope"] != "not_found" {
		t.Errorf("add: %d %v", res.StatusCode, got)
	}
	res, body = f.do(t, "DELETE", "/api/albums/"+id+"/assets", f.keyAna, map[string]any{"ids": []string{a, bo}})
	if got := albumResultsOf(t, body); res.StatusCode != 200 || got[a] != "ok" || got[bo] != "not_found" {
		t.Errorf("remove: %d %v", res.StatusCode, got)
	}
	// a is still in her camera roll, nowhere trashed.
	if code, got := f.getAsset(t, f.keyAna, a); code != 200 || f.m.Trashed(f.ids["a"]) || !got.IsFavorite {
		t.Errorf("a after removal: %d", code)
	}
	res, body = f.do(t, "GET", "/api/albums/"+id, f.keyAna, nil)
	if json.Unmarshal(body, &album) != nil || album.AssetCount != 2 {
		t.Errorf("album now: %s", body)
	}
	if res, _ := f.do(t, "DELETE", "/api/albums/"+id, f.keyAna, nil); res.StatusCode != 204 {
		t.Fatalf("delete: %d", res.StatusCode)
	}
	if res, _ := f.do(t, "GET", "/api/albums/"+id, f.keyAna, nil); res.StatusCode != 404 {
		t.Errorf("album still there: %d", res.StatusCode)
	}
	for _, p := range []string{b, c} {
		if code, _ := f.getAsset(t, f.keyAna, p); code != 200 {
			t.Errorf("%s lost with its album: %d", p, code)
		}
	}
	noPermanentDeletes(t, f.m)
}

// Deleting an album whose photo is in no other collection moves it to
// Uncategorized (made for it), as Ente's apps do.
func TestDeletingAnAlbumKeepsItsOnlyCopy(t *testing.T) {
	f := setup(t)
	ana := f.m.ByID(f.albums["Camera"]).Owner
	solo := f.m.AddCollection(ana, "Solo", fakemuseum.CollectionOptions{})
	s := f.m.AddFile(solo, fakemuseum.FileSpec{Name: "s.jpg", Taken: day(9)})
	if res, _ := f.do(t, "DELETE", "/api/albums/"+AlbumID(solo.ID), f.keyAna, nil); res.StatusCode != 204 {
		t.Fatalf("delete: %d", res.StatusCode)
	}
	if !f.m.Deleted(solo) {
		t.Error("album not deleted")
	}
	if code, _ := f.getAsset(t, f.keyAna, AssetID(s)); code != 200 || f.m.Trashed(s) {
		t.Errorf("photo lost: %d", code)
	}
	var uncategorized []int64
	for id := int64(1); id < 3000 && uncategorized == nil; id++ {
		if col := f.m.ByID(id); col != nil && col.Owner == ana && slices.Contains(f.m.FileIn(col), s) {
			uncategorized = f.m.FileIn(col)
		}
	}
	if !slices.Contains(uncategorized, s) {
		t.Error("photo is in no collection")
	}
	noPermanentDeletes(t, f.m)
}

// In an album someone shares as collaborator, a person adds and removes
// their own photos only; the album itself stays its owner's.
func TestCollaboratorAlbum(t *testing.T) {
	f := setup(t)
	bo := f.m.ByID(f.albums["Trip"]).Owner
	ana := f.m.ByID(f.albums["Camera"]).Owner
	collab := f.m.AddCollection(bo, "Collab", fakemuseum.CollectionOptions{})
	boFile := f.m.AddFile(collab, fakemuseum.FileSpec{Name: "b2.jpg", Taken: day(8)})
	f.m.ShareAs(collab, ana, "COLLABORATOR")
	a, id := AssetID(f.ids["a"]), AlbumID(collab.ID)
	res, body := f.do(t, "PUT", "/api/albums/"+id+"/assets", f.keyAna, map[string]any{"ids": []string{a}})
	if got := albumResultsOf(t, body); res.StatusCode != 200 || got[a] != "ok" {
		t.Fatalf("add: %d %s", res.StatusCode, body)
	}
	res, body = f.do(t, "DELETE", "/api/albums/"+id+"/assets", f.keyAna, map[string]any{"ids": []string{AssetID(boFile), a}})
	if got := albumResultsOf(t, body); res.StatusCode != 200 || got[AssetID(boFile)] != "no_permission" || got[a] != "ok" {
		t.Errorf("remove: %d %s", res.StatusCode, body)
	}
	if ids := f.m.FileIn(collab); !slices.Equal(ids, []int64{boFile}) {
		t.Errorf("album holds %v", ids)
	}
	for _, r := range [][2]string{{"PATCH", "/api/albums/" + id}, {"DELETE", "/api/albums/" + id}} {
		if res, _ := f.do(t, r[0], r[1], f.keyAna, map[string]any{"albumName": "x"}); res.StatusCode != 403 {
			t.Errorf("%s: %d", r[0], res.StatusCode)
		}
	}
	// Sharing through the API is refused.
	if res, _ := f.do(
		t,
		"POST",
		"/api/albums",
		f.keyAna,
		map[string]any{"albumName": "x", "albumUsers": []any{map[string]any{"userId": "u"}}},
	); res.StatusCode != 400 {
		t.Errorf("albumUsers: %d", res.StatusCode)
	}
}

func TestUploadChecks(t *testing.T) {
	f := setup(t)
	res, body := f.do(t, "POST", "/api/assets/bulk-upload-check", f.keyAna, map[string]any{"assets": []map[string]string{{"id": "x", "checksum": "abc"}}})
	if res.StatusCode != 200 || !strings.Contains(string(body), `"action":"accept"`) {
		t.Errorf("%d %s", res.StatusCode, body)
	}
	res, body = f.do(t, "POST", "/api/assets/exist", f.keyAna, map[string]any{"deviceAssetIds": []string{"x"}, "deviceId": "d"})
	if res.StatusCode != 200 || !strings.Contains(string(body), `"existingIds":[]`) {
		t.Errorf("%d %s", res.StatusCode, body)
	}
}

// An upload may take longer than the server's read timeout, as long as it
// keeps sending.
func TestSlowUploadOutlivesTheReadTimeout(t *testing.T) {
	f := setup(t)
	srv := httptest.NewUnstartedServer(f.api.Handler())
	srv.Config.ReadTimeout = 150 * time.Millisecond
	srv.Start()
	defer srv.Close()
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		fw, _ := mw.CreateFormFile("assetData", "slow.jpg")
		for i := range 6 {
			time.Sleep(60 * time.Millisecond)
			_, _ = fmt.Fprintf(fw, "part %d of a slow upload\n", i)
		}
		_ = mw.Close()
		_ = pw.Close()
	}()
	req, _ := http.NewRequest("POST", srv.URL+"/api/assets", pr)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("x-api-key", f.keyAna)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Errorf("%d", res.StatusCode)
	}
}
