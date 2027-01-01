# ente-immich

A read-only bridge that answers the Immich API from people's Ente Photos
libraries, so apps made for Immich work with RPCU Photos (photos.rpcu.io):
**Dawarich** (photos on the map), **TREK** (photos in trips), photo frames
(immich-kiosk, ImmichFrame) and others. Nothing changes in Ente, Dawarich or
TREK: the bridge looks like an Immich server to them.

- **Setup page** (port 8080, `https://photos-link.rpcu.io`): sign in with
  RPCU (Zitadel), type your Ente master password once, get an API key.
- **Immich API** (port 8081): `http://ente-immich.ente.svc:8081` inside the
  cluster (Dawarich), and `https://photos-link.rpcu.io/api/*` from outside
  (TREK), routed by the gateway.

## Connecting

1. Open `https://photos-link.rpcu.io` and sign in with RPCU. Your Ente account
   is the one with your RPCU account's (verified) email: it is not a field.
2. Type your Ente master password and press **Connect**. If the account has an
   authenticator app as second factor, the next screen asks only for the code.
   Accounts confirming logins by email, or with a passkey, can't connect: the
   page says so.
3. Copy the API key (shown once) and the address into the app:
   - Dawarich: Settings → Integrations → Immich, `http://ente-immich.ente.svc:8081`.
   - TREK: Settings → Photo providers → Immich, `https://photos-link.rpcu.io`.
   - Other Immich apps: the address as server URL, the key as API key.

The page then shows the connection (since when, photos, last read) with
**New key** (the old key stops working at once) and **Disconnect**.

## Endpoints

The bridge answers as Immich **2.0.0** (`GET /api/server/version`): albums
carry their assets (TREK reads `GET /api/albums/{id}` that way), search has
`albumIds` and `visibility`, and the timeline bucket is the columnar format
of Immich 1.133 and later.

| Endpoint | Used by | Notes |
| --- | --- | --- |
| `GET /api/server/ping`, `/version`, `/features`, `/config`, `/media-types` | all clients (no key) | fixed answers; features say no faces, no smart search |
| `GET /api/server/about` | clients' about pages | |
| `GET /api/users/me` | TREK (connection test), kiosks | id from the Ente user id, name = email's local part |
| `POST /api/search/metadata` | Dawarich, TREK | filters: `takenAfter/Before`, `albumIds`, `type`, `isFavorite`, `isArchived`, `visibility`, `originalFileName`, `id`, `withExif`, `order`, `page`/`size` (max 1000). Without `albumIds`: the person's own photos; with: those albums, shared ones included |
| `POST /api/search/random` | photo frames | same filters, `size` max 1000, not archived by default |
| `GET /api/timeline/buckets` | TREK | `[{timeBucket: "YYYY-MM-01T00:00:00.000Z", count}]` by local month; `albumId`, `isFavorite`, `isArchived`, `visibility`, `order` |
| `GET /api/timeline/bucket?timeBucket=` | Immich-style timelines | columnar (one array per field); accepts `2024-05` or `2024-05-01…` |
| `GET /api/assets/{id}` | TREK | full `AssetResponseDto`; camera details are null (Ente doesn't keep them in its metadata) |
| `GET /api/assets/{id}/thumbnail?size=` | Dawarich, TREK, frames | `thumbnail`/`preview`: Ente's thumbnail (JPEG). `fullsize`: the original for JPEG/PNG/WebP/GIF/AVIF, else the thumbnail |
| `GET /api/assets/{id}/original` | TREK, frames | decrypted while streaming, `Range` supported; live photos: the still image |
| `GET /api/assets/{id}/video/playback` | TREK | the original video (no transcoding), `Range` supported |
| `GET /api/albums` (`?shared=true`, `?assetId=`) | TREK | own albums, or albums shared with the person. Favorites, uncategorized and hidden are not albums |
| `GET /api/albums/{id}` (`?withoutAssets=true`) | TREK | with its assets (Immich 2.x shape) |
| `GET /api/albums/statistics` | clients | `owned`, `shared`, `notShared` |
| `GET /api/map/markers` | map views | located photos: `isArchived`, `isFavorite`, `fileCreatedAfter/Before` |
| `GET /api/people` | clients | always empty (stub, see below) |
| any `POST`/`PUT`/`PATCH`/`DELETE` elsewhere | uploads, edits | `403 {"message":"read-only bridge"}` |

Ids are UUID-shaped (`00000000-0000-4000-8000-<hex Ente id>` for assets,
`…-a000-…` albums, `…-b000-…` users), since some clients parse them as UUIDs.

**Not supported** (answered empty or null): people and faces (Ente computes
them on devices and keeps them encrypted in a form the bridge doesn't read),
places (`city`/`state`/`country`: Ente does no reverse geocoding on the
server), camera EXIF, thumbhash, file sizes, live photo videos
(`livePhotoVideoId` is null; the original is the still image), trash,
shared links, partners, memories, tags, uploads and every write.

## Security model

- **Connecting gives the bridge read access to your library.** With your
  master password it logs in like an Ente app (SRP: the password never leaves
  the bridge), decrypts your keys and keeps a session. Until you disconnect,
  the bridge can read your photos, and albums shared with you, to answer the
  apps holding your API key. It never writes to Ente.
- **Stored** (own Postgres database `ente_immich`): your RPCU subject and
  email, your Ente session token and keys sealed with XChaCha20-Poly1305
  (`ENTE_IMMICH_SEAL_KEY`, random nonce, your subject as associated data so
  one person's blob can't be used as another's), and the SHA-256 of your API
  key. The master password and the key derived from it live in memory during
  the connection only (the derived key is zeroed after use, and after 5
  minutes at most when waiting for a two-factor code); they are never stored
  or logged. Decrypted keys and the photo list live in the bridge's memory.
- **API keys**: `rpcu_imm_` + 32 random bytes (the prefix lets secret scanners
  spot a leaked one), shown once, one per person. Sent as `x-api-key`, or
  `?key=`/`?apiKey=` for photo frames that only take a URL (request logs never
  contain query strings).
- **Exposure**: `/api/*` is public at `https://photos-link.rpcu.io`. Failed
  keys are limited per client (10 a minute, then 429), each key to 1200
  requests a minute, request bodies to 64 KiB, pages to 1000. Every lookup
  goes through the caller's own library: another person's photo or album id
  answers 404, the same as one that doesn't exist. No CORS (apps call it
  server to server). Port 8080 never serves `/api`; port 8081 serves nothing
  but `/api` and `/healthz`.
- **Downloads**: thumbnails and originals come from the signed addresses
  museum hands out, fetched over https only from `ENTE_IMMICH_STORAGE_HOSTS`,
  without following redirects. Originals are decrypted chunk by chunk
  (authenticated), never stored.
- **Setup page**: Zitadel sign-in with PKCE, state and nonce, verified email
  required; session cookie `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax`,
  sealed with a key that lives in memory; a CSRF token in every form; 5
  connection attempts per person per 15 minutes; strict CSP (no inline
  script: the copy buttons are `/static/copy.js`), no framing, `no-store`.
- **Revoking**: *New key* stops the old key at once. *Disconnect* deletes the
  sealed secrets and the key and logs the bridge's Ente session out on museum,
  so the token dies too. Ending the session in Ente (or changing the
  password) also stops the bridge: apps then get 401 "connect again".
- **Residual risks**: someone with the bridge's memory, or its database *and*
  seal key, can read connected people's libraries, as the bridge can. A
  leaked API key reads that person's library until it is replaced. Photos are
  decrypted in the bridge to serve them (Ente's end-to-end encryption does
  not cover what the apps receive). Logs hold the Zitadel `sub`, routes and
  statuses, never keys, tokens, file names or coordinates.

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `ENTE_IMMICH_LISTEN_PORT` | `8080` | setup page |
| `ENTE_IMMICH_API_PORT` | `8081` | Immich API |
| `ENTE_IMMICH_PUBLIC_URL` | required | `https://photos-link.rpcu.io` (also shown as the outside API address) |
| `ENTE_IMMICH_OIDC_ISSUER` | RPCU's Zitadel | |
| `ENTE_IMMICH_OIDC_CLIENT_ID`, `_SECRET` | required | redirect URI `<PUBLIC_URL>/callback` |
| `ENTE_IMMICH_DATABASE_URL` | required | table `links` is created at start |
| `ENTE_IMMICH_SEAL_KEY` | required | base64 of 32 random bytes (`openssl rand -base64 32`); changing it means everyone connects again |
| `ENTE_IMMICH_ENTE_API` | `http://ente-museum.ente.svc:8080` | museum |
| `ENTE_IMMICH_IMMICH_URL` | `http://ente-immich.ente.svc:8081` | the inside address shown to people |
| `ENTE_IMMICH_STORAGE_HOSTS` | `photos-s3.rpcu.io` | comma-separated hosts museum's signed addresses may point to |

Memory: Ente's key derivation can use up to 1 GiB for accounts with
"sensitive" parameters; logins run one at a time. The photo list of each
connected person is kept in memory (about a kilobyte per photo) and refreshed
after 5 minutes. The database needs no backup: people can connect again.

## Development

```sh
devenv shell -- bash -c 'gofumpt -l . && golines --max-len=160 --dry-run . && go vet ./... && go test -race ./...'
```

Tests run against `internal/fakemuseum`, a museum and storage that encrypt
like Ente's apps (SRP with go-srp's server side). `internal/immich/testdata`
holds each endpoint's expected answer; `go test ./internal/immich -update`
rewrites them after a deliberate change.

License: AGPL-3.0 (it includes code from Ente, AGPL-3.0).
