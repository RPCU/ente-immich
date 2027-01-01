package immich

import (
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/RPCU/ente-immich/internal/library"
)

const (
	// uploadsPerKey run at once per key, uploadSlots for everyone (each
	// spools up to library.MaxUpload to disk).
	uploadsPerKey = 2
	uploadSlots   = 4
	// formOverhead is what an upload request may hold besides the file.
	formOverhead = 1 << 20
	// idleRead is how long an upload may send nothing before it is dropped;
	// after the first minute it must also average minRate, so a trickle can't
	// hold one of the few upload slots for the gateway's whole hour.
	idleRead = time.Minute
	minRate  = 32 << 10 // bytes a second
	// commitTime is how long encrypting and storing a spooled file may take.
	commitTime = 30 * time.Minute
	// maxField bounds a form field, maxFields their number.
	maxField  = 4 << 10
	maxFields = 32
)

// uploadResponse is Immich's AssetMediaResponseDto.
type uploadResponse struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// upload is POST /api/assets (multipart: assetData and its fields), read
// as it arrives: the file is encrypted to a temporary file on the way in,
// never held in memory. The same content already in the person's library
// answers "duplicate" with its id.
func (a *API) upload(w http.ResponseWriter, r *http.Request, c caller) {
	if !a.enterUpload(c.link.Subject) {
		writeJSON(w, http.StatusTooManyRequests, message("Too many uploads at once for this key, wait for one to finish"))
		return
	}
	defer a.leaveUpload(c.link.Subject)
	select {
	case a.uploads <- struct{}{}:
		defer func() { <-a.uploads }()
	default:
		writeJSON(w, http.StatusServiceUnavailable, message("The bridge is busy with other uploads, try again"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, a.maxUpload+formOverhead)
	rc := http.NewResponseController(w)
	mr, err := r.MultipartReader()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, message("Expected a multipart/form-data upload"))
		return
	}
	fields := map[string]string{}
	var sp *library.Spooled
	defer func() {
		if sp != nil {
			sp.Close()
		}
	}()
	for n := 0; ; n++ {
		_ = rc.SetReadDeadline(time.Now().Add(idleRead))
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || n > maxFields {
			a.uploadFailed(w, r, c, err)
			return
		}
		name := part.FormName()
		if name != "assetData" {
			v, err := io.ReadAll(io.LimitReader(part, maxField+1))
			if err != nil || len(v) > maxField {
				writeJSON(w, http.StatusBadRequest, message("A form field is too long"))
				return
			}
			fields[name] = string(v)
			continue
		}
		if sp != nil {
			writeJSON(w, http.StatusBadRequest, message("Only one assetData per upload"))
			return
		}
		if fields["filename"] == "" {
			fields["filename"] = part.FileName()
		}
		sp, err = library.Spool(&idleReader{r: part, rc: rc}, a.uploadDir, a.maxUpload)
		if err != nil {
			a.uploadFailed(w, r, c, err)
			return
		}
	}
	if sp == nil {
		writeJSON(w, http.StatusBadRequest, message("assetData is missing"))
		return
	}
	u, err := uploadFields(fields)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, message(err.Error()))
		return
	}
	// The body is read: no read deadline while the file is stored (an
	// expiring one would cancel the request), the write deadline bounds it.
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Now().Add(commitTime))
	id, duplicate, err := c.lib.Commit(r.Context(), sp, u)
	if err != nil {
		a.uploadFailed(w, r, c, err)
		return
	}
	if duplicate {
		writeJSON(w, http.StatusOK, uploadResponse{ID: AssetID(id), Status: "duplicate"})
		return
	}
	a.log.Info("uploaded", "sub", c.link.Subject, "bytes", sp.Size())
	writeJSON(w, http.StatusCreated, uploadResponse{ID: AssetID(id), Status: "created"})
}

// uploadFields reads the fields Immich apps send with a file.
func uploadFields(f map[string]string) (library.Upload, error) {
	u := library.Upload{Name: strings.TrimSpace(f["filename"])}
	if u.Name == "" || strings.ContainsAny(u.Name, "/\\\x00") {
		u.Name = "upload"
	}
	var err error
	if u.Created, err = optionalTime(f["fileCreatedAt"]); err != nil {
		return u, errors.New("fileCreatedAt must be an ISO 8601 date")
	}
	if u.Modified, err = optionalTime(f["fileModifiedAt"]); err != nil {
		return u, errors.New("fileModifiedAt must be an ISO 8601 date")
	}
	u.Favorite, _ = strconv.ParseBool(f["isFavorite"])
	archived, _ := strconv.ParseBool(f["isArchived"])
	switch f["visibility"] {
	case "", "timeline":
	case "archive":
		archived = true
	default:
		return u, errors.New("visibility must be timeline or archive (Ente's hidden and locked photos are not supported)")
	}
	u.Archived = archived
	return u, nil
}

func optionalTime(s string) (time.Time, error) {
	if s = strings.TrimSpace(s); s == "" {
		return time.Time{}, nil
	}
	t, _, err := parseDate(s)
	return t, err
}

// uploadFailed answers a failed upload: too large (413), empty or
// malformed (400), else as any failure.
func (a *API) uploadFailed(w http.ResponseWriter, r *http.Request, c caller, err error) {
	var tooBig *http.MaxBytesError
	switch {
	case errors.Is(err, library.ErrTooLarge), errors.As(err, &tooBig):
		writeJSON(w, http.StatusRequestEntityTooLarge, message("The file is too large: the bridge takes up to 4 GiB"))
	case errors.Is(err, errTooSlow):
		writeJSON(w, http.StatusRequestTimeout, message("The upload was too slow (under 32 KiB/s): try again on a better connection"))
	case errors.Is(err, library.ErrEmpty):
		writeJSON(w, http.StatusBadRequest, message("The file is empty"))
	case err == nil, errors.Is(err, multipart.ErrMessageTooLarge), errors.Is(err, io.ErrUnexpectedEOF):
		writeJSON(w, http.StatusBadRequest, message("The upload is malformed or was cut off"))
	default:
		a.failure(r.Context(), w, c.link, err)
	}
}

// idleReader pushes the read deadline back on every read: an upload may
// take long, but may not stall.
type idleReader struct {
	r     io.Reader
	rc    *http.ResponseController
	start time.Time
	n     int64
}

// errTooSlow drops an upload sent slower than minRate.
var errTooSlow = errors.New("upload too slow")

func (i *idleReader) Read(p []byte) (int, error) {
	now := time.Now()
	if i.start.IsZero() {
		i.start = now
	}
	if el := now.Sub(i.start); el > idleRead && float64(i.n) < minRate*el.Seconds() {
		return 0, errTooSlow
	}
	if i.rc != nil {
		_ = i.rc.SetReadDeadline(now.Add(idleRead))
	}
	n, err := i.r.Read(p)
	i.n += int64(n)
	return n, err
}

func (a *API) enterUpload(subject string) bool {
	a.inFlightMu.Lock()
	defer a.inFlightMu.Unlock()
	if a.uploading[subject] >= uploadsPerKey {
		return false
	}
	a.uploading[subject]++
	return true
}

func (a *API) leaveUpload(subject string) {
	a.inFlightMu.Lock()
	defer a.inFlightMu.Unlock()
	if a.uploading[subject]--; a.uploading[subject] <= 0 {
		delete(a.uploading, subject)
	}
}

// bulkUploadCheck is POST /api/assets/bulk-upload-check. Immich apps send
// SHA-1 checksums, which Ente doesn't keep: every file is accepted, and a
// duplicate is found by content when it is uploaded.
func (a *API) bulkUploadCheck(w http.ResponseWriter, r *http.Request, _ caller) {
	var body struct {
		Assets []struct {
			ID string `json:"id"`
		} `json:"assets"`
	}
	if !decode(w, r, &body) {
		return
	}
	type result struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	out := make([]result, 0, len(body.Assets))
	for _, as := range body.Assets {
		out = append(out, result{ID: as.ID, Action: "accept"})
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": out})
}

// existing is POST /api/assets/exist: Ente doesn't know Immich's device
// asset ids, so none exist (duplicates are found by content on upload).
func (a *API) existing(w http.ResponseWriter, r *http.Request, _ caller) {
	var body map[string]any
	if !decode(w, r, &body) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"existingIds": []string{}})
}
