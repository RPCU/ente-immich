# ente-immich

A bridge that answers the Immich API from people's Ente Photos libraries,
so apps made for Immich work with RPCU Photos (photos.rpcu.io):
**Dawarich** (photos on the map), **TREK** (photos in trips), photo frames
(immich-kiosk, ImmichFrame), Immich uploaders and others. It reads, and
makes the changes Ente can make (upload, favourite, archive, edit, albums,
move to trash); it never deletes anything for good. Nothing changes in Ente,
Dawarich or TREK: the bridge looks like an Immich server to them.

- **Setup page** (port 8080, `https://photos-code.rpcu.io/apps`): the
  "Other apps" tab of the RPCU Photos account, next to ente-code's
  "Sign-in codes" at `/` of the same host. Sign in with RPCU (Zitadel), type
  your Ente master password once, get an API key.
- **Immich API** (port 8081): `http://ente-immich.ente.svc:8081` inside the
  cluster (Dawarich), and `https://photos-api.rpcu.io/immich` from outside
  (TREK; the gateway strips `/immich`), a host of its own so the API never
  shares an origin with the setup page.

## Connecting

1. Open `https://photos-code.rpcu.io/apps` and sign in with RPCU. Your Ente account
   is the one with your RPCU account's (verified) email: it is not a field.
2. Type your Ente master password and press **Connect**. If the account has an
   authenticator app as second factor, the next screen asks only for the code.
   Accounts confirming logins by email, or with a passkey, can't connect: the
   page says so. So can't accounts whose password settings would need more
   than 1 GiB (memory × passes above 4 GiB, or more than 16 passes).
3. Choose what the key may do besides seeing (default: see only): **Upload**,
   **Change** (favourite, archive, date, place, description, albums), **Move
   to trash**; or the presets *See only* and *See and change everything*.
   Dawarich reads, and with its *Enrich photos* writes places onto photos
   without one (See, + Change for enrichment: `PUT /api/assets/{id}` with
   `latitude`/`longitude`); TREK reads, and uploads if you use its photo
   upload (See + Upload). Dawarich calls the bridge only when someone uses
   photos in it (map or trips with photos, the Immich import, enrichment):
   it has no scheduled Immich job.
4. Copy the API key (shown once) and the address into the app:
   - Dawarich: Settings → Integrations → Immich, `http://ente-immich.ente.svc:8081`.
   - TREK: Settings → Photo providers → Immich, `https://photos-api.rpcu.io/immich`.
   - Other Immich apps: the address as server URL, the key as API key.

The page then shows the key's use: "Last used 5 min ago, by Dawarich, inside
RPCU" (or "never used yet"), and the reads, uploads, changes and moves to
trash since the key was made. It says in plain words what the key allows
(see, change, never delete for good) and that it switches itself off after
90 days without use, with **New key** and **Disconnect**. **New key** asks
for the master password again (and the code, with two factors): RPCU can't
unlock your keys without your key or your password. Connecting again after
a password change, or after the key was switched off, also gives a new key.

## Endpoints

The bridge answers as Immich **2.0.0** (`GET /api/server/version`): albums
carry their assets (TREK reads `GET /api/albums/{id}` that way), search has
`albumIds` and `visibility`, and the timeline bucket is the columnar format
of Immich 1.133 and later.

| Endpoint | Permission | Used by | Notes |
| --- | --- | --- | --- |
| `GET /api/server/ping`, `/version`, `/features`, `/config`, `/media-types` | none (no key) | all clients (no key) | fixed answers; features say no faces, no smart search |
| `GET /api/server/about` | See (`server.about`) | clients' about pages | |
| `GET /api/users/me` | See (`user.read`) | TREK (connection test), kiosks | id from the Ente user id, name = email's local part |
| `POST /api/search/metadata` | See (`asset.read`) | Dawarich, TREK | filters: `takenAfter/Before`, `albumIds`, `type`, `isFavorite`, `isArchived`, `visibility`, `originalFileName`, `id`, `withExif`, `order`, `page`/`size` (max 1000). Without `albumIds`: the person's own photos; with: those albums, shared ones included |
| `POST /api/search/random` | See (`asset.read`) | photo frames | same filters, `size` max 1000, not archived by default |
| `GET /api/timeline/buckets` | See (`timeline.read`) | TREK | `[{timeBucket: "YYYY-MM-01T00:00:00.000Z", count}]` by local month; `albumId`, `isFavorite`, `isArchived`, `visibility`, `order` |
| `GET /api/timeline/bucket?timeBucket=` | See (`timeline.read`) | Immich-style timelines | columnar (one array per field); accepts `2024-05` or `2024-05-01…` |
| `GET /api/assets/{id}` | See (`asset.read`) | TREK | full `AssetResponseDto`; camera details are null (Ente doesn't keep them in its metadata) |
| `GET /api/assets/{id}/thumbnail?size=` | See (`asset.view`) | Dawarich, TREK, frames | `thumbnail`/`preview`: Ente's thumbnail (JPEG). `fullsize`: the original for JPEG/PNG/WebP/GIF/AVIF, else the thumbnail |
| `GET /api/assets/{id}/original` | See (`asset.download`) | TREK, frames | decrypted while streaming, one `Range` (several: the whole file; a seek past 1000 unread 4 MiB chunks: 416); live photos: the still image (zip up to 50 MiB, 16 parts) |
| `GET /api/assets/{id}/video/playback` | See (`asset.view`) | TREK | the original video (no transcoding), `Range` supported |
| `GET /api/albums` (`?shared=true`, `?assetId=`) | See (`album.read`) | TREK | own albums, or albums shared with the person. Favorites, uncategorized and hidden are not albums |
| `GET /api/albums/{id}` (`?withoutAssets=true`) | See (`album.read`) | TREK | with its assets (Immich 2.x shape) |
| `GET /api/albums/statistics` | See (`album.statistics`) | clients | `owned`, `shared`, `notShared` |
| `GET /api/map/markers` | See (login only in Immich) | map views | located photos: `isArchived`, `isFavorite`, `fileCreatedAfter/Before` |
| `GET /api/people` | See (`person.read`) | clients | always empty (stub, see below) |
| `POST /api/assets` (multipart `assetData` + `fileCreatedAt`, `fileModifiedAt`, `filename`, `isFavorite`, `visibility`) | Upload (`asset.upload`) | uploaders, mobile apps | encrypted like Ente's apps into the person's Uncategorized; `201 {id, status:"created"}`, or `200 {id, status:"duplicate"}` when the same content (Ente's BLAKE2b hash) is already theirs. Date and place from the JPEG's EXIF when present. Up to 4 GiB (413 above) |
| `POST /api/assets/bulk-upload-check`, `POST /api/assets/exist` | Upload (`asset.upload`) | uploaders | everything accepted / nothing exists (Ente has no SHA-1 or device ids); duplicates are caught on upload |
| `PUT /api/assets/{id}`, `PUT /api/assets` (`ids`) | Change (`asset.update`) | Dawarich (enrichment), clients | `isFavorite` (Ente's Favorites, made if missing), `visibility` `archive`/`timeline` (or `isArchived`), `dateTimeOriginal`, `latitude`+`longitude`, `description`; own photos only (403 for others'). The single form answers the asset, the bulk one 204 |
| `DELETE /api/assets` (`ids`, `force`) | Move to trash (`asset.delete`) | clients | moves own photos to Ente's trash (restorable there). `force` is ignored: the bridge never deletes for good |
| `POST /api/albums` (`albumName`, `description`, `assetIds`) | Change (`album.create`) | clients | a new album with the person's own photos; `albumUsers` refused (share in RPCU Photos) |
| `PATCH /api/albums/{id}` | Change (`album.update`) | clients | `albumName`, `description`; the owner only |
| `DELETE /api/albums/{id}` | Change (`album.delete`) | clients | the album goes, its photos stay (moved to another of the owner's collections, Uncategorized at worst); the owner only |
| `PUT`, `DELETE /api/albums/{id}/assets` (`ids`) | Change (`albumAsset.create`, `albumAsset.delete`) | clients | add own photos (album owner, collaborator or admin), remove without deleting; per asset `{id, success, error}` with `duplicate`, `no_permission`, `not_found` |
| `GET /api/api-keys/me` | See (`apiKey.read`) | clients checking their key | Immich's `ApiKeyResponseDto`: `id` (UUID-shaped, from the key's hash), `name` "RPCU bridge", `createdAt`, `updatedAt`, `permissions` (the Immich names the key covers) |
| anything else under `/api` |  | | `404 {"message":"Not supported by the Ente bridge"}` |

A key is made with **See** (every key) and any of **Upload**, **Change**
and **Move to trash**. A request the key isn't allowed gets Immich's
answer, `403 {"message":"Missing required permission: asset.upload","error":"Forbidden","statusCode":403,"correlationId":"…"}`,
before its Ente keys are opened or museum is called. The Immich names are
those of Immich 2.0's `Permission` enum. Every error body has Immich
2.0's shape (`message`, `error`, `statusCode`, a random `correlationId`).
Narrowing racing a New key (another tab) says "Your key just changed:
check its permissions again" instead of saving.

Ids are UUID-shaped (`00000000-0000-4000-8000-<hex Ente id>` for assets,
`…-a000-…` albums, `…-b000-…` users), since some clients parse them as UUIDs.

**Not supported** (answered empty or null): people and faces (Ente computes
them on devices and keeps them encrypted in a form the bridge doesn't read),
places (`city`/`state`/`country`: Ente does no reverse geocoding on the
server), camera EXIF, thumbhash, file sizes, live photo videos
(`livePhotoVideoId` is null; the original is the still image), the trash
(restoring and emptying are done in RPCU Photos), hidden and locked photos,
sharing, shared links, partners, memories, tags, stacks, ratings and live
photo uploads. Uploaded HEIC, AVIF, RAW and videos get a neutral placeholder
thumbnail (no ffmpeg or libheif in the bridge; Ente's apps may make a real
one later), JPEG/PNG/GIF/WebP a real one (720 px, like Ente's).

## Security model

- **Connecting gives the bridge read and write access to your library.**
  With your master password it logs in like an Ente app (SRP: the password
  never leaves the bridge), decrypts your keys and keeps a session. Until
  you disconnect, apps holding your API key can read your photos (and
  albums shared with you) and change them: upload, favourite, archive, edit
  date/place/description, make and edit albums, move to the trash. The API
  key is the protection: anyone with it can do all that.
- **Nothing is deleted for good.** Deleting moves photos to Ente's trash
  (`POST /files/trash`), whatever `force` says; the client has no call to
  museum's `/trash/delete` or `/trash/empty`, and deletes albums only with
  `keepFiles=true` after moving the owner's photos to another of their
  collections. Tests check no permanent delete is ever sent. The stored
  session token is still a full Ente session: whoever could unlock it could
  delete your data with another client. That is why only your API key
  unlocks it, and why Disconnect logs it out on museum when it can.
- **Writes stay in the caller's library**: an id they can't see answers 404
  (nothing reaches museum); a photo or album they see but don't own answers
  403 (museum's own rules apply too: only owners edit photos and albums,
  collaborators add their own photos).
- **Permissions per key**, checked before anything else (see Endpoints).
  The set the key was made with is part of the inner layer's associated
  data (`<subject>\x00perms=<sorted names>`), and stored in `granted`; what
  the key may do now is in `perms`, with `perms_mac`: HMAC-SHA256 (key:
  HKDF of the seal key, info `ente-immich perms mac v1`) over subject, key
  hash and `perms`, written by the bridge on connect and on each
  narrowing. What counts is `perms ∩ granted`, and never beyond the set
  the secrets were opened with (kept with the library in memory); a
  missing or wrong MAC makes the key see only (logged with the subject).
  So a database writer without the seal key can't change a key's
  permissions at all: not widen them, not undo a narrowing (only take
  them down to see only, as deleting the row would). With the seal key
  too, they can restore a narrowed key up to its `granted` set, never
  beyond: a changed `granted` makes the secrets refuse to open. Taking a permission away on the page applies at the
  next request, no password; adding one needs New key (the master
  password), because the set is locked with the secrets. A row without
  `granted` (from before permissions) asks to connect again.
- **Only your API key unlocks your Ente keys.** The session token and keys
  are locked twice, each layer XChaCha20-Poly1305 with a random nonce and
  your subject as associated data:
  - inside, with a key derived from your API key: HKDF-SHA256 over the
    key's 32 random bytes, a random 32-byte salt of the row, info
    `ente-immich secrets v2`;
  - outside, with `ENTE_IMMICH_SEAL_KEY`.

  The key itself is never stored, only its SHA-256 for the lookup. A
  plain hash is enough for 256 random bits (no brute force), and it tells
  nothing about the HKDF key: SHA-256 of the whole key string and salted
  HKDF with its own info are unrelated functions of a secret nobody can
  guess. So the server can't open anyone's keys at rest, and no background
  job needs them: an app's request opens them, the library lives in memory
  while the key is used, and both are dropped an hour after the last
  request (never while a request still uses them, e.g. a long upload or
  video), on New key and on Disconnect. A dropped library takes no new
  request and no write (a request caught mid-way gets 503 "try again",
  never a "connect again"), and its keys are zeroed when the last request
  using it ends (best effort,
  since Go can copy memory it manages, e.g. decryption buffers or a
  growing slice, and never promises to clear those copies). The 5-minute
  refresh happens only on a request. A row from before this scheme (no
  salt) asks to connect again. If Disconnect or New key happens while a
  request is opening the row, the opened copy is wiped, not kept, and that
  request gets 401 "Invalid API key" (its key no longer exists).
- **Uploads**: at most 4 GiB each (413 above), 2 at once per key and 4 in
  all; read as they arrive (the read deadline moves on with each read, so a
  stalled upload is dropped after a minute, and one averaging under 32 KiB/s
  after its first minute gets 408) and encrypted on the way in
  into a temporary file in `ENTE_IMMICH_UPLOAD_DIR` (only ciphertext touches
  the disk; the file is unlinked at once and removed after). Images are
  decoded for a thumbnail only up to 64 MiB and an estimated 200 MB of
  decoding memory (from the header: 16-bit PNGs and progressive JPEGs count
  more), one at a time; larger ones get the placeholder. A duplicate is
  only ever matched against photos the bridge shows, never hidden ones. Uploads go only to museum's presigned addresses on
  `ENTE_IMMICH_STORAGE_HOSTS`, with the Content-MD5 they were signed for.
- **Stored** (own Postgres database `ente_immich`): your RPCU subject and
  email, your locked Ente session token and keys (above), the salt, the
  SHA-256 of your API key, when it was made and its activity (last use,
  where from, the app's name, four counters) and its permissions (`granted`,
  `perms`, `perms_mac`). Switched-off keys leave a
  tombstone (subject, key hash, date) for 180 days, only to explain the
  401. Tables `links` and `tombstones` are created, and new columns added,
  at start (`ADD COLUMN IF NOT EXISTS`). At each start the bridge revokes `CONNECT`/`TEMPORARY` on its database
  and everything on schema `public` from `PUBLIC`, so other roles of the
  cluster can't get in. The DSN is handed to pgx as it is: use
  `sslmode=verify-full&sslrootcert=…` (nothing strips or overrides them).
- **Passwords**: the master password and the key derived from it live in
  memory during the connection only (the derived key is zeroed after use,
  and wiped by a timer 5 minutes after a login starts waiting for its
  two-factor code); never stored or logged. Argon2 settings museum announces
  are bounded (≤ 1 GiB, ≤ 16 passes, memory × passes ≤ 4 GiB) before any
  derivation, and one login derives at a time (others wait up to 20 s, then
  get "busy, try again"). museum's SRP value B is checked (B mod N ≠ 0).
- **API keys**: `rpcu_imm_` + 32 random bytes (the prefix lets secret scanners
  spot a leaked one), shown once, one per person. A key unused for 90 days
  switches itself off: a daily sweep in the bridge deletes its row (the
  locked keys go with it); apps then get 401 "This key was switched off
  after 90 days without use: reconnect at `<PUBLIC_URL><BASE_PATH>`", and the
  page shows when, above Connect.
- **Activity**: counted in memory per key and written to Postgres once a
  minute and at shutdown (never a write per request); only successful
  requests count, and only for the key that made them (a replaced key's
  late request doesn't count for the new one). "inside RPCU" means the request had no `X-Forwarded-For`,
  "internet" that it had one (the gateway adds it to every outside
  request). Display only: a client can add the header to look like
  "internet", never remove the gateway's to look like "inside RPCU". The
  app is the User-Agent's product name (before the first `/` or space),
  printable ASCII, at most 60 characters, HTML-escaped on the page. Sent as `x-api-key`, or
  `?key=`/`?apiKey=` for photo frames that only take a URL (request logs never
  contain query strings).
- **Exposure**: the API is public at `https://photos-api.rpcu.io/immich` (its
  own host); the setup page at `https://photos-code.rpcu.io/apps`. Port 8080
  serves nothing but `ENTE_IMMICH_BASE_PATH` (`/apps`) and `/healthz`, never
  `/api`; port 8081 serves nothing but `/api` and `/healthz`.
  - A valid key is looked up first and is never slowed by others' failures.
    Wrong keys: 10 a minute per client address, then 429; past 50 a second
    from everyone together, each wrong attempt waits up to a second (slows a
    flood, locks nobody out).
  - The client address is the connection's, unless the peer is in
    `ENTE_IMMICH_TRUSTED_PROXIES` (the gateway): then `X-Forwarded-For` is
    read from the right, skipping trusted proxies. With none configured,
    `X-Forwarded-For` is ignored.
  - Per key: 1200 requests a minute and 8 at once (then 429 for that key).
    In-memory media work (thumbnails ≤ 2 MiB, live photos) runs 16 at a time.
    Bodies ≤ 64 KiB (uploads: see above), pages ≤ 1000 items and page
    numbers ≤ 1,000,000, `albumIds` ≤ 100, ≤ 1000 ids per write.
  - Every lookup goes through the caller's own library: another person's
    photo or album id answers 404, the same as one that doesn't exist.
  - Content types: media is served for display only as JPEG, PNG, WebP, GIF,
    AVIF, HEIC/HEIF, MP4, QuickTime, WebM or Matroska; anything else (HTML,
    SVG, XML, PDF, scripts…) is `application/octet-stream` as an attachment,
    whatever the file name says. Every answer has `nosniff` and
    `Content-Security-Policy: default-src 'none'; sandbox; form-action 'none'; frame-ancestors 'none'`.
    No CORS (apps call it server to server).
- **Network**: museum is reached in the cluster over plain HTTP
  (`ente-museum.ente.svc:8080`). A Cilium policy limits the bridge's egress
  to museum, Postgres, DNS, Zitadel and `photos-s3.rpcu.io`.
- **Downloads**: thumbnails and originals come from the signed addresses
  museum hands out, fetched over https only from `ENTE_IMMICH_STORAGE_HOSTS`,
  without following redirects. Originals are decrypted chunk by chunk
  (authenticated, constant-time tag check, only message and final chunks
  accepted), never stored. Logs name a failed request's host, never its
  path or query (signatures, emails).
- **Setup page**: Zitadel sign-in with PKCE, state and nonce, verified email
  required; login and session cookies `__Host-`, `Path=/`, `Secure`,
  `HttpOnly`, `SameSite=Lax`, sealed with a key that lives in memory; a CSRF
  token in every form; 5 connection attempts per person per 15 minutes;
  strict CSP (no inline script: the copy buttons are `/apps/static/copy.js`),
  no framing, `no-store`. Its cookies (`__Host-ente-immich`,
  `__Host-ente-immich-login`) don't collide with ente-code's
  (`__Secure-ente-code-login`, `Path=/callback`) on the shared host.
- **Revoking**: *New key* (password again) replaces the row: the old key
  stops at once and opens nothing. *Disconnect* needs no secret: it deletes
  the row (locked keys, key hash, activity, any tombstone) and drops the library from
  memory. If an app used the key in the last hour, the bridge also logs its
  Ente session out on museum; otherwise nobody can open that session's
  token anymore, and it stays listed in RPCU Photos (Settings → Active
  sessions) until ended there, as the page says. Ending the session in Ente
  (or changing the password) also stops the bridge: apps then get 401
  "connect again".
- **What a leak gives an attacker**:
  - *The database alone* (a dump, a backup, another role): emails,
    subjects, key hashes, activity. No Ente token or key: the outer layer
    needs the seal key, the inner one the API key.
  - *The database and the seal key* (the bridge's Kubernetes secret): still
    no Ente token or key: the outer layer opens, the inner one needs each
    person's API key, which is stored nowhere. With write access too,
    they can restore a narrowed key's permissions up to the set it was
    made with, never beyond. (Write access to the database alone changes
    no permission: see above.)
  - *The bridge's memory* (a dump of the running pod, root on its node):
    the Ente sessions and keys of people whose apps used their key in the
    last hour, and the photo list and photos being served. That is the
    remaining exposure. Others' keys are still locked.
  - *One API key*: that person's library through the API, as far as its
    permissions go (see only by default; what it trashes stays
    restorable for 30 days)
    until New key, Disconnect or 90 days unused. Alone it opens nothing
    (the locked row is in the database). With the database and the seal
    key too, it opens that one person's Ente session.
  - Photos are decrypted in the bridge to serve them (Ente's end-to-end
    encryption doesn't cover what the apps receive). Rate limits live in memory: run one
  replica. Logs hold the Zitadel `sub`, routes and statuses, never keys,
  tokens, emails, file names or coordinates.

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `ENTE_IMMICH_LISTEN_PORT` | `8080` | setup page |
| `ENTE_IMMICH_API_PORT` | `8081` | Immich API |
| `ENTE_IMMICH_PUBLIC_URL` | required | the setup page's host only, `https://photos-code.rpcu.io` |
| `ENTE_IMMICH_BASE_PATH` | `/apps` | the page's path on that host: every page, file, form and the sign-in callback live under it |
| `ENTE_IMMICH_API_PUBLIC_URL` | `https://photos-api.rpcu.io/immich` | the API's outside address, shown to people for TREK and other outside apps |
| `ENTE_IMMICH_UPLOAD_DIR` | system temp dir | where uploads are spooled (encrypted) while stored: give it room for 4 × 4 GiB, e.g. an `emptyDir` with a `sizeLimit` when the root file system is read-only |
| `ENTE_IMMICH_TRUSTED_PROXIES` | empty | CIDR ranges of the gateway, whose `X-Forwarded-For` is believed; empty: ignored |
| `ENTE_IMMICH_OIDC_ISSUER` | RPCU's Zitadel | |
| `ENTE_IMMICH_OIDC_CLIENT_ID`, `_SECRET` | required | redirect URI `<PUBLIC_URL><BASE_PATH>/callback` (`https://photos-code.rpcu.io/apps/callback`) |
| `ENTE_IMMICH_DATABASE_URL` | required | e.g. `postgresql://ente_immich:…@ente-postgres-rw:5432/ente_immich?sslmode=verify-full&sslrootcert=/etc/ente-postgres-ca/ca.crt`; tables `links` and `tombstones` are created (columns added) at start |
| `ENTE_IMMICH_SEAL_KEY` | required | base64 of 32 random bytes (`openssl rand -base64 32`), the outer lock; changing it means everyone connects again |
| `ENTE_IMMICH_ENTE_API` | `http://ente-museum.ente.svc:8080` | museum |
| `ENTE_IMMICH_IMMICH_URL` | `http://ente-immich.ente.svc:8081` | the inside address shown to people |
| `ENTE_IMMICH_STORAGE_HOSTS` | `photos-s3.rpcu.io` | comma-separated hosts museum's signed addresses may point to |

Restoring: don't restore `ente_immich` from a backup. A restored row still
opens with its old API key (the encryption binds only the subject), so it
would bring back keys people replaced or disconnected. If it ever happens,
clear the table right after (`DELETE FROM links;`): everyone connects
again, which is all the database is worth.

Memory: Ente's key derivation can use up to 1 GiB for accounts with
"sensitive" parameters; logins run one at a time. The photo list of each
person whose apps used their key in the last hour is kept in memory (about
a kilobyte per photo), refreshed on a request when older than 5 minutes,
and right after each write. A thumbnail being made can
take up to 200 MB (one at a time). The database needs no
backup (see Restoring): people can connect again.

## Development

```sh
devenv shell -- bash -c 'gofumpt -l . && golines --max-len=160 --dry-run . && go vet ./... && go test -race ./...'
```

Tests run against `internal/fakemuseum`, a museum and storage that encrypt
like Ente's apps (SRP with go-srp's server side) and apply museum's rules to
writes (ownership, roles, magic metadata versions, uploads signed for a
length and MD5, albums deleted only when empty); it records every call, so
tests check that nothing is ever deleted for good. `internal/immich/testdata`
holds each endpoint's expected answer; `go test ./internal/immich -update`
rewrites them after a deliberate change.

License: AGPL-3.0 (it includes code from Ente, AGPL-3.0).
