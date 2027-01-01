package immich

import (
	"net/http"
)

// Version is the Immich version the bridge answers as. It decides clients'
// code paths: 2.x albums carry their assets (TREK reads them from
// GET /api/albums/{id}), search has albumIds and visibility, and the
// timeline bucket is the columnar format of 1.133 and later.
var Version = struct {
	Major int `json:"major"`
	Minor int `json:"minor"`
	Patch int `json:"patch"`
}{2, 0, 0}

func (a *API) ping(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"res": "pong"})
}

func (a *API) version(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, Version)
}

func (a *API) about(w http.ResponseWriter, _ *http.Request, _ caller) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version": "v2.0.0", "versionUrl": "https://github.com/RPCU/ente-immich", "licensed": false,
		"build": "ente-immich", "repository": "RPCU/ente-immich", "repositoryUrl": "https://github.com/RPCU/ente-immich",
	})
}

// features: everything that would need Immich's own processing is off.
func (a *API) features(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{
		"smartSearch": false, "facialRecognition": false, "duplicateDetection": false, "map": true,
		"reverseGeocoding": false, "importFaces": false, "sidecar": false, "search": true, "trash": false,
		"oauth": false, "oauthAutoLaunch": false, "passwordLogin": false, "configFile": false, "email": false,
	})
}

func (a *API) serverConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"loginPageMessage": "", "trashDays": 0, "userDeleteDelay": 0, "oauthButtonText": "", "isInitialized": true,
		"isOnboarded": true, "externalDomain": "", "publicUsers": false, "mapDarkStyleUrl": "", "mapLightStyleUrl": "",
		"maintenanceMode": false,
	})
}

func (a *API) mediaTypes(w http.ResponseWriter, _ *http.Request) {
	var image, video []string
	for ext, t := range mimeTypes {
		if t[:5] == "video" {
			video = append(video, ext)
		} else {
			image = append(image, ext)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"image": image, "video": video, "sidecar": []string{}})
}

// me is Immich's UserAdminResponseDto for the linked account.
func (a *API) me(w http.ResponseWriter, _ *http.Request, c caller) {
	u := user(c.lib.UserID(), c.link.Email)
	created := formatTime(c.link.Created)
	writeJSON(w, http.StatusOK, map[string]any{
		"id": u.ID, "email": u.Email, "name": u.Name, "profileImagePath": "", "avatarColor": u.AvatarColor,
		"profileChangedAt": u.ProfileChangedAt, "storageLabel": nil, "shouldChangePassword": false, "isAdmin": false,
		"createdAt": created, "updatedAt": created, "deletedAt": nil, "oauthId": "", "quotaSizeInBytes": nil,
		"quotaUsageInBytes": nil, "status": "active", "license": nil,
	})
}

// people: Ente recognises faces on people's devices and keeps the result
// encrypted in a form the bridge doesn't read, so there are none.
func (a *API) people(w http.ResponseWriter, _ *http.Request, _ caller) {
	writeJSON(w, http.StatusOK, map[string]any{"people": []any{}, "total": 0, "hidden": 0, "hasNextPage": false})
}
