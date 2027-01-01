# AGENTS.md

- Go, no cgo: standard library plus `pgx`, `golang.org/x/crypto`,
  `kong/go-srp` (Ente's login), `minio/blake2b-simd` (libsodium's KDF and
  Ente's content hash) and `golang.org/x/image` (WebP decoding, thumbnail
  scaling). No external tools (no ffmpeg, no libheif).
  One template, one stylesheet, one small script (`web/static/copy.js`).
- Layout: `internal/config` (`ENTE_IMMICH_*`), `internal/auth` (OIDC, same as
  ente-code), `internal/entecrypto` (copied Ente crypto + `seek.go`),
  `internal/ente` (museum client: login, lists, downloads, logout;
  `write.go`: every museum write), `internal/library` (one person's
  decrypted list, searches, media; `write.go`, `albums_write.go`,
  `upload.go`: changes, done the way Ente's web app does them),
  `internal/media` (kind, JPEG EXIF, thumbnails),
  `internal/store` (links with secrets locked by the API key and the seal
  key, key hashes, activity, tombstones), `internal/activity` (per-key
  counts flushed each minute, 90-day expiry), `internal/server`
  (setup page, port 8080, under `BASE_PATH`), `internal/immich` (the API,
  port 8081; writes in `upload.go`, `edit.go`, `albumsw.go`),
  `internal/fakemuseum` (tests only; `writes.go` applies museum's rules).
- The setup page is the "Other apps" tab of the RPCU Photos account on
  ente-code's host: its header and tab styles are copied from RPCU/ente-code
  (`web/templates/page.html`, the end of `web/static/app.css`): change both
  together.
- The README's security model and endpoint table must stay true.
- Configuration (`ENTE_IMMICH_*`, table in the README) includes
  `BASE_PATH` (the page's path on `PUBLIC_URL`'s host), `UPLOAD_DIR`,
  `API_PUBLIC_URL` (the API's own public address, shown on the page),
  `TRUSTED_PROXIES` (CIDRs whose `X-Forwarded-For` is believed; empty:
  ignored) and `STORAGE_HOSTS` (where downloads may go). Add new ones to
  `internal/config`, its test and the README together.

## Check

```sh
devenv shell -- bash -c 'gofumpt -l . && golines --max-len=160 --dry-run . && go vet ./... && go test -race ./... && go run golang.org/x/vuln/cmd/govulncheck@latest ./...'
```

## Rules

- Never delete for good. Deleting is `POST /files/trash`; `force` is
  ignored; there is no client method for `/trash/delete`, `/trash/empty` or
  deleting a collection without `keepFiles=true`, and none may be added.
  Taking a person's own file out of their album moves it to another of
  their collections (Uncategorized at worst), never orphans it. Write tests
  end with `noPermanentDeletes`.
- Every asset/album lookup goes through the caller's `library.Library`: an id
  they can't see is `ErrNotFound` → 404 (and nothing reaches museum); seen
  but someone else's is `ErrForbidden` → 403. Never look up by id anywhere
  else.
- Writes go through `library` methods: they hold `writeMu`, follow what
  Ente's web app does (cite the file), and end with `refresh` so the next
  read sees the change. Magic metadata updates send museum's version back
  and retry once after a refresh on `ente.ErrConflict`.
- Uploads are never held in memory: `library.Spool` encrypts into an
  unlinked temporary file; only ciphertext touches the disk.
- Never log or put in an error: passwords, derived keys, tokens, API keys,
  file names, captions, coordinates, the database URL. Log the Zitadel `sub`
  and route patterns (never raw paths with queries: `?key=` holds a key).
- Password and derived key only in memory for the connection; `Pending.Wipe`
  on every path. Connections only for the session's verified email.
- Storage downloads only through `ente.Client.Open`, uploads only through
  `ente.Client.Put` (allowlist, https, no redirects). Outbound requests have
  timeouts and size caps.
- Log errors through `ente.SafeError` (a failed request's host only).
- Media is inline only for the types in `immich.inlineTypes`; everything
  else is an `application/octet-stream` attachment.
- A valid API key is looked up before any failed-auth limit applies.
- Every authenticated route needs an entry in `immich.routePerms` (our
  permission + Immich's name): `Handler` panics without one and a test
  checks both ways. Permission checks run before unlocking and before any
  museum call. A new write kind gets a `store.Perm` (page, README table,
  `AllPerms`) rather than riding on an existing one silently. Effective
  permissions are `perms ∩ granted ∩ the grant the library was opened
  with`; `granted` is in the inner AAD: never widen without the password. Every
  write of `perms` goes through `Save`/`Narrow`, which write `perms_mac`.
- JSON errors go through `writeJSON(status, message(...))` (or
  `immichError`): Immich 2.0's shape with a `correlationId`.
- Only the API key opens a person's Ente secrets (`store.Unlock`; inner
  HKDF layer from the key, outer `ENTE_IMMICH_SEAL_KEY`). Nothing may need
  them without a request: no background job, no code path that opens a
  link without its key. They live only in `library.Registry` (dropped and
  wiped after `IdleTTL` unused, on New key, Disconnect and expiry). New
  key = the connect flow again (password, TOTP); Disconnect works without
  secrets. Don't store the key, derived keys or plaintext secrets anywhere.
  Call museum with a library only while holding it (`Registry.Get` or
  `Use`, then `Release`): a held library is never wiped under you, a
  dropped one refuses writes (`ErrWiped` → 503, never `MarkBroken`).
  `MarkBroken`, `ForgetKey` and activity are scoped to the key hash.
- Activity: `activity.Tracker` in memory, written at most each minute and
  at shutdown; never a database write per request. Schema changes are
  idempotent statements appended to `store.migrations`
  (`ADD COLUMN IF NOT EXISTS`), never edits of earlier ones.
- Port 8080 routes only `BASE_PATH` and `/healthz` (never `/api`); 8081 only
  `/api` and `/healthz` (tests).
- Pushing to `main` builds `zot.rpcu.io/public/ente-immich:<8-char SHA>`
  (tests first). atlas pins the tag in `clusters/production/ente`.

## Adding an endpoint

1. Read what the client sends and reads (its source, not Immich's docs).
2. Add the handler to the family's file in `internal/immich` (or a new small
   file), register it in `api.go`'s `authed` map (or the public list only if
   Immich serves it without a key), and answer with the types of
   `mapping.go`. A new field goes in `mapping.go`, once, for every endpoint.
3. Data comes from `library` (add a `Query` field or method there, with a
   test in `library_test.go`), never from museum directly.
4. Add the request to `TestGoldenAnswers` and the fields the client reads to
   `TestClientsFields`, run `go test ./internal/immich -update`, read the new
   `testdata/*.json`, and add the row to the README's table.

A write also needs:

5. The museum call in `internal/ente/write.go`, with the route and request
   struct of museum (`server/cmd/museum/main.go`, `server/ente/*.go`) in its
   comment, and the same endpoint in `internal/fakemuseum/writes.go` with
   museum's permission checks (the fake must refuse what museum refuses).
6. A `library` method (see Rules) that checks ownership first and lets
   `sortOut`/`own` answer 404/403.
7. Tests in `internal/immich/writes_test.go`: the round trip (read back
   through the API), another person's id → 404 with no museum call
   (`TestWritesStayInTheCallersLibrary`), someone else's photo or album →
   403, and `noPermanentDeletes`. Update the README's table and security
   model.

## Upgrading the copied Ente code

Copied from github.com/ente/ente at commit
`d7115b1ee4e7a98908d029923ed864e3328ae2b9` (header in each file):

- `internal/entecrypto/stream.go` ← `cli/internal/crypto/stream.go`
- `internal/entecrypto/utils.go` ← `cli/internal/crypto/utils.go`
- `internal/entecrypto/crypto.go` ← `cli/internal/crypto/crypto.go` and
  `crypto_native.go`, trimmed
- `internal/ente` follows `cli/internal/api` (request and response shapes)
  and `cli/pkg/live_photo.go` (the zip's `image.*`/`video.*` entries);
  `write.go` follows museum's routes and request structs.
- `internal/library` writes and uploads follow the web app:
  `web/packages/new/photos/services/{collection,file}.ts`,
  `web/packages/gallery/services/upload/{upload-service,remote,thumbnail}.ts`,
  `web/packages/media/{magic-metadata,file-metadata}.ts` and
  `web/packages/base/crypto/libsodium.ts` (hash, blobs).

To re-diff against a newer commit:

```sh
OLD=d7115b1ee4e7a98908d029923ed864e3328ae2b9 NEW=<commit>
for f in cli/internal/crypto/{stream,utils,crypto,crypto_native}.go cli/internal/api/{login,login_type,collection,files}.go cli/pkg/live_photo.go \
  server/cmd/museum/main.go server/ente/{file,collection,trash,upload}.go \
  web/packages/new/photos/services/{collection,file}.ts web/packages/gallery/services/upload/{upload-service,remote,thumbnail}.ts \
  web/packages/media/{magic-metadata,file-metadata}.ts web/packages/base/crypto/libsodium.ts; do
  for c in $OLD $NEW; do gh api "repos/ente/ente/contents/$f?ref=$c" --jq .content | base64 -d > "/tmp/$c-$(basename $f)"; done
  diff -u "/tmp/$OLD-$(basename $f)" "/tmp/$NEW-$(basename $f)"
done
```

Port what changed, update the commit in the headers and here, and run the
tests (the fake museum encrypts the way the apps do: change it too if the
format moves). Ente's file chunk size (4 MiB) is what `seek.go` and
`library.Spool` rely on; Ente's visibility values (archived 1, hidden 2)
are in `internal/ente/decrypt.go`.
