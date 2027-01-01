package immich

import (
	"bytes"
	"mime"
	"net/http"
	"path"
	"strings"

	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/library"
)

// photo reads {id} and finds it in the caller's library: an id of someone
// else's photo is "not found", like one that doesn't exist.
func (a *API) photo(w http.ResponseWriter, r *http.Request, c caller) (library.Item, bool) {
	id, ok := parseID(assetPrefix, r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, message("Not found"))
		return library.Item{}, false
	}
	item, err := c.lib.Photo(id)
	if err != nil {
		a.failure(r.Context(), w, c.link, err)
		return library.Item{}, false
	}
	return item, true
}

// asset is GET /api/assets/{id}: the full AssetResponseDto.
func (a *API) asset(w http.ResponseWriter, r *http.Request, c caller) {
	item, ok := a.photo(w, r, c)
	if !ok {
		return
	}
	out := ToAsset(item, true)
	owner := user(item.OwnerID, c.link.Email)
	if !item.Mine {
		owner = user(item.OwnerID, "")
	}
	out.Owner = &owner
	writeJSON(w, http.StatusOK, out)
}

func mediaHeaders(w http.ResponseWriter, contentType string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "private, max-age=86400")
}

// thumbnail is GET /api/assets/{id}/thumbnail?size=thumbnail|preview|fullsize.
// Ente keeps one rendition (its thumbnail), used for thumbnail and preview;
// fullsize is the original for images browsers show, else the thumbnail.
func (a *API) thumbnail(w http.ResponseWriter, r *http.Request, c caller) {
	item, ok := a.photo(w, r, c)
	if !ok {
		return
	}
	if r.URL.Query().Get("size") == "fullsize" && !item.Video() {
		if ext := originalExt(item); webImage(MIMEType("x"+ext, false)) {
			a.serveOriginal(w, r, c, item, false)
			return
		}
	}
	img, err := c.lib.Thumbnail(r.Context(), item.ID)
	if err != nil {
		a.failure(r.Context(), w, c.link, err)
		return
	}
	mediaHeaders(w, "image/jpeg")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(img)
}

// originalExt is the extension of what the original serves: for a live
// photo its image (unknown before it is unpacked, so the name's).
func originalExt(item library.Item) string { return strings.ToLower(path.Ext(item.Name)) }

// original is GET /api/assets/{id}/original: the decrypted original, read
// from storage while it is sent, with Range support. For a live photo, its
// still image.
func (a *API) original(w http.ResponseWriter, r *http.Request, c caller) {
	item, ok := a.photo(w, r, c)
	if !ok {
		return
	}
	a.serveOriginal(w, r, c, item, true)
}

// playback is GET /api/assets/{id}/video/playback: the original video (no
// transcoding), with Range support.
func (a *API) playback(w http.ResponseWriter, r *http.Request, c caller) {
	item, ok := a.photo(w, r, c)
	if !ok {
		return
	}
	if !item.Video() {
		writeJSON(w, http.StatusNotFound, message("Not a video"))
		return
	}
	a.serveOriginal(w, r, c, item, false)
}

func (a *API) serveOriginal(w http.ResponseWriter, r *http.Request, c caller, item library.Item, download bool) {
	name := item.Name
	if item.FileType == ente.FileTypeLive {
		img, ext, err := c.lib.LiveImage(r.Context(), item.ID)
		if err != nil {
			a.failure(r.Context(), w, c.link, err)
			return
		}
		name = strings.TrimSuffix(name, path.Ext(name)) + ext
		a.serve(w, r, name, item, download, bytes.NewReader(img))
		return
	}
	f, err := c.lib.Open(r.Context(), item.ID)
	if err != nil {
		a.failure(r.Context(), w, c.link, err)
		return
	}
	defer f.Close()
	a.serve(w, r, name, item, download, f)
}

type readSeeker interface {
	Read([]byte) (int, error)
	Seek(int64, int) (int64, error)
}

func (a *API) serve(w http.ResponseWriter, r *http.Request, name string, item library.Item, download bool, content readSeeker) {
	mediaHeaders(w, MIMEType(name, item.Video()))
	disposition := "inline"
	if download {
		disposition = "attachment"
	}
	if v := mime.FormatMediaType(disposition, map[string]string{"filename": name}); v != "" {
		w.Header().Set("Content-Disposition", v)
	}
	// ServeContent answers Range, If-Range and HEAD; a failure after the
	// headers only cuts the response.
	http.ServeContent(w, r, "", item.Modified, content)
}
