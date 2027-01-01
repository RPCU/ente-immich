package immich

// The one mapping layer between Ente's photos and Immich's DTOs: every
// endpoint answers with these types, so a field is fixed in one place.

import (
	"fmt"
	"mime"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/RPCU/ente-immich/internal/library"
)

// Immich ids are UUIDs and some clients parse them as such, so Ente's
// numeric ids are written as UUIDs of a fixed shape, one prefix per kind.
const (
	assetPrefix = "00000000-0000-4000-8000-"
	albumPrefix = "00000000-0000-4000-a000-"
	userPrefix  = "00000000-0000-4000-b000-"
)

func encodeID(prefix string, id int64) string { return fmt.Sprintf("%s%012x", prefix, id) }

// AssetID is an Ente file id as an Immich asset id.
func AssetID(id int64) string { return encodeID(assetPrefix, id) }

// AlbumID is an Ente collection id as an Immich album id.
func AlbumID(id int64) string { return encodeID(albumPrefix, id) }

// UserID is an Ente user id as an Immich user id.
func UserID(id int64) string { return encodeID(userPrefix, id) }

// parseID reads an id written by encodeID with this prefix (or a plain
// decimal id); ok is false for anything else.
func parseID(prefix, s string) (int64, bool) {
	hex, found := strings.CutPrefix(strings.ToLower(s), prefix)
	if found && len(hex) == 12 {
		n, err := strconv.ParseInt(hex, 16, 64)
		return n, err == nil && n > 0
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil && n > 0 && !found
}

const immichTime = "2006-01-02T15:04:05.000Z"

func formatTime(t time.Time) string {
	if t.IsZero() {
		t = time.Unix(0, 0)
	}
	return t.UTC().Format(immichTime)
}

func formatMicros(us int64) string { return formatTime(time.UnixMicro(us)) }

// mimeTypes covers what phones make that Go's table lacks.
var mimeTypes = map[string]string{
	".heic": "image/heic", ".heif": "image/heif", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png",
	".webp": "image/webp", ".gif": "image/gif", ".avif": "image/avif", ".dng": "image/x-adobe-dng", ".tif": "image/tiff",
	".tiff": "image/tiff", ".mov": "video/quicktime", ".mp4": "video/mp4", ".m4v": "video/x-m4v", ".3gp": "video/3gpp",
	".mkv": "video/x-matroska", ".webm": "video/webm", ".avi": "video/x-msvideo",
}

// MIMEType guesses a file's type from its name.
func MIMEType(name string, video bool) string {
	ext := strings.ToLower(path.Ext(name))
	if t, ok := mimeTypes[ext]; ok {
		return t
	}
	if t := mime.TypeByExtension(ext); t != "" {
		return t
	}
	if video {
		return "video/mp4"
	}
	return "application/octet-stream"
}

// webImage says browsers show this type (so it can stand for a preview).
func webImage(mimeType string) bool {
	switch mimeType {
	case "image/jpeg", "image/png", "image/webp", "image/gif", "image/avif":
		return true
	}
	return false
}

// Asset is Immich's AssetResponseDto.
type Asset struct {
	ID               string   `json:"id"`
	DeviceAssetID    string   `json:"deviceAssetId"`
	DeviceID         string   `json:"deviceId"`
	OwnerID          string   `json:"ownerId"`
	LibraryID        *string  `json:"libraryId"`
	Type             string   `json:"type"`
	OriginalPath     string   `json:"originalPath"`
	OriginalFileName string   `json:"originalFileName"`
	OriginalMimeType string   `json:"originalMimeType"`
	Thumbhash        *string  `json:"thumbhash"`
	FileCreatedAt    string   `json:"fileCreatedAt"`
	FileModifiedAt   string   `json:"fileModifiedAt"`
	LocalDateTime    string   `json:"localDateTime"`
	CreatedAt        string   `json:"createdAt"`
	UpdatedAt        string   `json:"updatedAt"`
	IsFavorite       bool     `json:"isFavorite"`
	IsArchived       bool     `json:"isArchived"`
	IsTrashed        bool     `json:"isTrashed"`
	IsOffline        bool     `json:"isOffline"`
	Visibility       string   `json:"visibility"`
	Duration         string   `json:"duration"`
	ExifInfo         *Exif    `json:"exifInfo,omitempty"`
	LivePhotoVideoID *string  `json:"livePhotoVideoId"`
	People           []any    `json:"people"`
	Tags             []any    `json:"tags"`
	Checksum         string   `json:"checksum"`
	Stack            *any     `json:"stack"`
	DuplicateID      *string  `json:"duplicateId"`
	Resized          bool     `json:"resized"`
	HasMetadata      bool     `json:"hasMetadata"`
	UnassignedFaces  []any    `json:"unassignedFaces"`
	Owner            *UserDTO `json:"owner,omitempty"`
}

// Exif is Immich's ExifResponseDto. Ente keeps no camera details in clear
// metadata, so those stay null.
type Exif struct {
	Make             *string  `json:"make"`
	Model            *string  `json:"model"`
	ExifImageWidth   *int     `json:"exifImageWidth"`
	ExifImageHeight  *int     `json:"exifImageHeight"`
	FileSizeInByte   *int64   `json:"fileSizeInByte"`
	Orientation      *string  `json:"orientation"`
	DateTimeOriginal string   `json:"dateTimeOriginal"`
	ModifyDate       string   `json:"modifyDate"`
	TimeZone         *string  `json:"timeZone"`
	LensModel        *string  `json:"lensModel"`
	FNumber          *float64 `json:"fNumber"`
	FocalLength      *float64 `json:"focalLength"`
	ISO              *int     `json:"iso"`
	ExposureTime     *string  `json:"exposureTime"`
	Latitude         *float64 `json:"latitude"`
	Longitude        *float64 `json:"longitude"`
	City             *string  `json:"city"`
	State            *string  `json:"state"`
	Country          *string  `json:"country"`
	Description      string   `json:"description"`
	ProjectionType   *string  `json:"projectionType"`
	Rating           *int     `json:"rating"`
}

func positive(n int) *int {
	if n <= 0 {
		return nil
	}
	return &n
}

// duration is Immich's "H:MM:SS.ffffff".
func duration(seconds float64) string {
	d := time.Duration(seconds * float64(time.Second))
	h, m, s := int(d.Hours()), int(d.Minutes())%60, d.Seconds()-float64(int(d.Minutes())*60)
	return fmt.Sprintf("%d:%02d:%09.6f", h, m, s)
}

// ToAsset maps a photo to Immich's asset. withExif false leaves exifInfo out,
// like Immich's search without withExif.
func ToAsset(it library.Item, withExif bool) Asset {
	id := AssetID(it.ID)
	a := Asset{
		ID:               id,
		DeviceAssetID:    id,
		DeviceID:         "ente",
		OwnerID:          UserID(it.OwnerID),
		Type:             "IMAGE",
		OriginalPath:     "ente/" + strconv.FormatInt(it.ID, 10),
		OriginalFileName: it.Name,
		OriginalMimeType: MIMEType(it.Name, it.Video()),
		FileCreatedAt:    formatTime(it.Taken),
		FileModifiedAt:   formatTime(it.Modified),
		LocalDateTime:    formatTime(it.LocalTime()),
		CreatedAt:        formatTime(it.Taken),
		UpdatedAt:        formatMicros(it.Updated),
		IsFavorite:       it.Favorite,
		IsArchived:       it.Archived,
		Visibility:       "timeline",
		Duration:         duration(it.Duration),
		People:           []any{},
		Tags:             []any{},
		Resized:          true,
		HasMetadata:      true,
		UnassignedFaces:  []any{},
	}
	if it.Video() {
		a.Type = "VIDEO"
	}
	if it.Archived {
		a.Visibility = "archive"
	}
	if withExif {
		a.ExifInfo = &Exif{
			ExifImageWidth:   positive(it.Width),
			ExifImageHeight:  positive(it.Height),
			DateTimeOriginal: formatTime(it.Taken),
			ModifyDate:       formatTime(it.Modified),
			Latitude:         it.Lat,
			Longitude:        it.Lng,
			Description:      it.Caption,
		}
	}
	return a
}

// UserDTO is Immich's UserResponseDto.
type UserDTO struct {
	ID               string `json:"id"`
	Email            string `json:"email"`
	Name             string `json:"name"`
	ProfileImagePath string `json:"profileImagePath"`
	AvatarColor      string `json:"avatarColor"`
	ProfileChangedAt string `json:"profileChangedAt"`
}

func user(id int64, email string) UserDTO {
	name, _, _ := strings.Cut(email, "@")
	return UserDTO{ID: UserID(id), Email: email, Name: name, AvatarColor: "primary", ProfileChangedAt: formatTime(time.Time{})}
}

// Album is Immich's AlbumResponseDto (v2: it carries its assets).
type Album struct {
	ID                         string      `json:"id"`
	OwnerID                    string      `json:"ownerId"`
	Owner                      UserDTO     `json:"owner"`
	AlbumName                  string      `json:"albumName"`
	Description                string      `json:"description"`
	AlbumThumbnailAssetID      *string     `json:"albumThumbnailAssetId"`
	CreatedAt                  string      `json:"createdAt"`
	UpdatedAt                  string      `json:"updatedAt"`
	StartDate                  *string     `json:"startDate"`
	EndDate                    *string     `json:"endDate"`
	LastModifiedAssetTimestamp *string     `json:"lastModifiedAssetTimestamp"`
	AssetCount                 int         `json:"assetCount"`
	Shared                     bool        `json:"shared"`
	HasSharedLink              bool        `json:"hasSharedLink"`
	IsActivityEnabled          bool        `json:"isActivityEnabled"`
	Order                      string      `json:"order"`
	AlbumUsers                 []AlbumUser `json:"albumUsers"`
	Assets                     []Asset     `json:"assets"`
}

// AlbumUser is one person an album is shared with.
type AlbumUser struct {
	User UserDTO `json:"user"`
	Role string  `json:"role"`
}

// ToAlbum maps an album. assets nil gives an empty list (withoutAssets).
func ToAlbum(a library.AlbumInfo, ownerEmail string, assets []library.Item) Album {
	if !a.Mine {
		ownerEmail = a.OwnerEmail
	}
	out := Album{
		ID:                AlbumID(a.ID),
		OwnerID:           UserID(a.OwnerID),
		Owner:             user(a.OwnerID, ownerEmail),
		AlbumName:         a.Name,
		Description:       a.Description,
		CreatedAt:         formatMicros(a.Updated),
		UpdatedAt:         formatMicros(a.Updated),
		AssetCount:        a.Count,
		Shared:            a.Shared,
		IsActivityEnabled: false,
		Order:             "desc",
		AlbumUsers:        []AlbumUser{},
		Assets:            []Asset{},
	}
	if a.Count > 0 {
		cover, start, end := AssetID(a.Cover), formatTime(a.Start), formatTime(a.End)
		out.AlbumThumbnailAssetID, out.StartDate, out.EndDate, out.LastModifiedAssetTimestamp = &cover, &start, &end, &end
	}
	for _, s := range a.Sharees {
		role := "viewer"
		if s.Role == "COLLABORATOR" || s.Role == "ADMIN" {
			role = "editor"
		}
		out.AlbumUsers = append(out.AlbumUsers, AlbumUser{User: user(s.ID, s.Email), Role: role})
	}
	for _, it := range assets {
		out.Assets = append(out.Assets, ToAsset(it, true))
	}
	return out
}
