package ente

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/RPCU/ente-immich/internal/entecrypto"
)

// Ente's visibility values, in the magic metadata of files and collections
// (web/packages/media/file-metadata.ts ItemVisibility: visible 0,
// archived 1, hidden 2).
const (
	VisibilityVisible  = 0
	VisibilityArchived = 1
	visibilityHidden   = 2
	// subTypeDefaultHidden is the collection that holds hidden files.
	subTypeDefaultHidden = 2
)

// Ente's collection types that are not albums people made.
const (
	TypeFavorites     = "favorites"
	TypeUncategorized = "uncategorized"
)

// Magic is decrypted magic metadata and the version museum has: an update
// merges into Data and sends Version back.
type Magic struct {
	Version int
	Data    map[string]any
}

// Album is a decrypted collection: only what the bridge needs.
type Album struct {
	ID      int64
	Key     []byte
	Name    string
	Type    string
	OwnerID int64
	// OwnerEmail and Sharees come from museum in clear.
	OwnerEmail string
	Sharees    []CollectionUser
	// Updated is museum's updationTime (microseconds).
	Updated  int64
	Hidden   bool
	Archived bool
	// Description is the album's caption; Public its public magic metadata.
	Description string
	Public      Magic
}

// Role is the account's role in the album: OWNER, or its sharee role
// (VIEWER, COLLABORATOR, ADMIN).
func (a Album) Role(userID int64) string {
	if a.OwnerID == userID {
		return "OWNER"
	}
	for _, s := range a.Sharees {
		if s.ID == userID {
			return s.Role
		}
	}
	return ""
}

// CanAdd says the account may add its files (museum's CanAdd: owner,
// collaborator, admin).
func (a Album) CanAdd(userID int64) bool {
	switch a.Role(userID) {
	case "OWNER", "COLLABORATOR", "ADMIN":
		return true
	}
	return false
}

// Owned says the account owns the album.
func (a Album) Owned(userID int64) bool { return a.OwnerID == userID }

// IsAlbum says it is an album people made or shared (not favorites,
// uncategorized or the hidden collection).
func (a Album) IsAlbum() bool {
	return a.Type != TypeFavorites && a.Type != TypeUncategorized && !a.Hidden
}

// DecryptCollection opens a collection: the account's own (key sealed with
// the master key) or one shared with it (key sealed to its key pair).
func DecryptCollection(s Secrets, c Collection) (Album, error) {
	var key []byte
	var err error
	if c.Owner.ID == s.UserID {
		key, err = entecrypto.SecretBoxOpenBase64(c.EncryptedKey, c.KeyDecryptionNonce, s.MasterKey)
	} else {
		var sealed []byte
		sealed, err = base64.StdEncoding.DecodeString(c.EncryptedKey)
		if err == nil {
			key, err = entecrypto.SealedBoxOpen(sealed, s.PublicKey, s.SecretKey)
		}
	}
	if err != nil {
		return Album{}, errors.New("collection key can't be decrypted")
	}
	a := Album{ID: c.ID, Key: key, Type: c.Type, OwnerID: c.Owner.ID, OwnerEmail: c.Owner.Email, Sharees: c.Sharees, Updated: c.UpdationTime}
	a.Name = c.Name
	if c.EncryptedName != "" {
		name, err := entecrypto.SecretBoxOpenBase64(c.EncryptedName, c.NameDecryptionNonce, key)
		if err != nil {
			return Album{}, errors.New("collection name can't be decrypted")
		}
		a.Name = string(name)
	}
	// Own albums keep their visibility in magicMetadata, shared ones in the
	// sharee's sharedMagicMetadata.
	meta := c.MagicMetadata
	if c.Owner.ID != s.UserID {
		meta = c.SharedMagicMetadata
	}
	if meta != nil && meta.Data != "" {
		var m struct {
			Visibility int `json:"visibility"`
			SubType    int `json:"subType"`
		}
		if err := openJSON(meta, key, &m); err != nil {
			return Album{}, errors.New("collection metadata can't be decrypted")
		}
		a.Hidden = m.Visibility == visibilityHidden || m.SubType == subTypeDefaultHidden
		a.Archived = m.Visibility == VisibilityArchived
	}
	if pm := c.PublicMagicMetadata; pm != nil && pm.Data != "" {
		a.Public.Version = pm.Version
		if err := openJSON(pm, key, &a.Public.Data); err != nil {
			return Album{}, errors.New("collection public metadata can't be decrypted")
		}
		a.Description, _ = a.Public.Data["caption"].(string)
	}
	return a, nil
}

// Ente's file types (metadata fileType).
const (
	FileTypeImage = 0
	FileTypeVideo = 1
	FileTypeLive  = 2
)

// Photo is a decrypted file: only what the bridge needs.
type Photo struct {
	ID       int64
	OwnerID  int64
	FileType int
	Name     string
	Caption  string
	// Taken is when the photo was taken (edited in Ente if it was), UTC.
	Taken time.Time
	// Modified is the file's modification time, UTC.
	Modified time.Time
	// Updated is museum's last change of the file (microseconds).
	Updated int64
	// Local is the wall-clock time where it was taken, when Ente knows it.
	Local         string
	Lat, Lng      *float64
	Width, Height int
	// Duration in seconds, for videos.
	Duration float64
	Size     int64
	Archived bool
	Hidden   bool
	// Hash is Ente's content hash (base64 BLAKE2b-512; "image:video" for
	// live photos), used to spot duplicates.
	Hash string
	// Private and Public are the magic metadata, for updates.
	Private, Public Magic
	// Key, FileHeader and ThumbHeader decrypt the content and the thumbnail.
	Key         []byte
	FileHeader  []byte
	ThumbHeader []byte
}

// Video says the photo is a video.
func (p Photo) Video() bool { return p.FileType == FileTypeVideo }

// DecryptFile opens a file of the album.
func DecryptFile(a Album, f File) (Photo, error) {
	key, err := entecrypto.SecretBoxOpenBase64(f.EncryptedKey, f.KeyDecryptionNonce, a.Key)
	if err != nil {
		return Photo{}, errors.New("file key can't be decrypted")
	}
	var meta map[string]any
	if f.Metadata.DecryptionHeader != "" {
		b, err := entecrypto.DecryptChaChaBase64(f.Metadata.EncryptedData, key, f.Metadata.DecryptionHeader)
		if err != nil || json.Unmarshal(b, &meta) != nil {
			return Photo{}, errors.New("file metadata can't be decrypted")
		}
	}
	var private, public map[string]any
	if f.MagicMetadata != nil && f.MagicMetadata.Data != "" {
		if err := openJSON(f.MagicMetadata, key, &private); err != nil {
			return Photo{}, errors.New("file magic metadata can't be decrypted")
		}
	}
	if f.PublicMagicMetadata != nil && f.PublicMagicMetadata.Data != "" {
		if err := openJSON(f.PublicMagicMetadata, key, &public); err != nil {
			return Photo{}, errors.New("file public metadata can't be decrypted")
		}
	}
	thumbHeader, err1 := base64.StdEncoding.DecodeString(f.Thumbnail.DecryptionHeader)
	fileHeader, err2 := base64.StdEncoding.DecodeString(f.File.DecryptionHeader)
	if err1 != nil || err2 != nil {
		return Photo{}, errors.New("decryption header is malformed")
	}
	p := Photo{ID: f.ID, OwnerID: f.OwnerID, Updated: f.UpdationTime, Key: key, FileHeader: fileHeader, ThumbHeader: thumbHeader}
	if f.Info != nil {
		p.Size = f.Info.FileSize
	}
	if f.MagicMetadata != nil {
		p.Private = Magic{Version: f.MagicMetadata.Version, Data: private}
	}
	if f.PublicMagicMetadata != nil {
		p.Public = Magic{Version: f.PublicMagicMetadata.Version, Data: public}
	}
	p.Hash, _ = meta["hash"].(string)
	if p.Hash == "" {
		// Older live photos keep the two halves apart.
		img, _ := meta["imageHash"].(string)
		vid, _ := meta["videoHash"].(string)
		if img != "" && vid != "" {
			p.Hash = img + ":" + vid
		}
	}
	p.FileType = int(number(meta["fileType"]))
	p.Name, _ = meta["title"].(string)
	if name, ok := public["editedName"].(string); ok && name != "" {
		p.Name = name
	}
	p.Caption, _ = public["caption"].(string)
	// Ente's times are microseconds since the epoch.
	if t := number(public["editedTime"]); t != 0 {
		p.Taken = time.UnixMicro(int64(t)).UTC()
	} else if t := number(meta["creationTime"]); t != 0 {
		p.Taken = time.UnixMicro(int64(t)).UTC()
	}
	if t := number(meta["modificationTime"]); t != 0 {
		p.Modified = time.UnixMicro(int64(t)).UTC()
	} else {
		p.Modified = p.Taken
	}
	if local, ok := public["dateTime"].(string); ok {
		p.Local = local
	}
	p.Width, p.Height = int(number(public["w"])), int(number(public["h"]))
	p.Duration = number(meta["duration"])
	// An edited location wins (0,0 there means "removed"); 0,0 in the
	// original metadata is Ente's "no location".
	if _, edited := public["lat"]; edited {
		p.Lat, p.Lng = location(public, "lat", "long")
	} else {
		p.Lat, p.Lng = location(meta, "latitude", "longitude")
	}
	switch int(number(private["visibility"])) {
	case VisibilityArchived:
		p.Archived = true
	case visibilityHidden:
		p.Hidden = true
	}
	return p, nil
}

func openJSON(m *MagicMetadata, key []byte, out any) error {
	b, err := entecrypto.DecryptChaChaBase64(m.Data, key, m.Header)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func number(v any) float64 {
	f, _ := v.(float64)
	return f
}

// location reads a latitude and longitude, refusing missing, 0,0 and
// impossible values.
func location(m map[string]any, latKey, lngKey string) (*float64, *float64) {
	lat, ok1 := m[latKey].(float64)
	lng, ok2 := m[lngKey].(float64)
	if !ok1 || !ok2 || (lat == 0 && lng == 0) || math.Abs(lat) > 90 || math.Abs(lng) > 180 {
		return nil, nil
	}
	return &lat, &lng
}
