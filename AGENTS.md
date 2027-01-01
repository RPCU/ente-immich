# AGENTS.md

- Go, no cgo: standard library plus `pgx`, `golang.org/x/crypto`,
  `kong/go-srp` (Ente's login) and `minio/blake2b-simd` (libsodium's KDF).
  One template, one stylesheet, one small script (`web/static/copy.js`).
- Layout: `internal/config` (`ENTE_IMMICH_*`), `internal/auth` (OIDC, same as
  ente-code), `internal/entecrypto` (copied Ente crypto + `seek.go`),
  `internal/ente` (museum client: login, lists, downloads, logout),
  `internal/library` (one person's decrypted list, searches, media),
  `internal/store` (links, sealed secrets, key hashes), `internal/server`
  (setup page, port 8080), `internal/immich` (the API, port 8081),
  `internal/fakemuseum` (tests only).
- The README's security model and endpoint table must stay true.
- Configuration (`ENTE_IMMICH_*`, table in the README) includes
  `API_PUBLIC_URL` (the API's own public host, shown on the page),
  `TRUSTED_PROXIES` (CIDRs whose `X-Forwarded-For` is believed; empty:
  ignored) and `STORAGE_HOSTS` (where downloads may go). Add new ones to
  `internal/config`, its test and the README together.

## Check

```sh
devenv shell -- bash -c 'gofumpt -l . && golines --max-len=160 --dry-run . && go vet ./... && go test -race ./... && go run golang.org/x/vuln/cmd/govulncheck@latest ./...'
```

## Rules

- Read-only. Nothing may write to Ente; every Immich write answers 403.
- Every asset/album lookup goes through the caller's `library.Library`: an id
  they can't see is `ErrNotFound` → 404. Never look up by id anywhere else.
- Never log or put in an error: passwords, derived keys, tokens, API keys,
  file names, captions, coordinates, the database URL. Log the Zitadel `sub`
  and route patterns (never raw paths with queries: `?key=` holds a key).
- Password and derived key only in memory for the connection; `Pending.Wipe`
  on every path. Connections only for the session's verified email.
- Storage downloads only through `ente.Client.Open` (allowlist, https, no
  redirects). Outbound requests have timeouts and size caps.
- Log errors through `ente.SafeError` (a failed request's host only).
- Media is inline only for the types in `immich.inlineTypes`; everything
  else is an `application/octet-stream` attachment.
- A valid API key is looked up before any failed-auth limit applies.
- Port 8080 never routes `/api`; 8081 only `/api` and `/healthz` (tests).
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

## Upgrading the copied Ente code

Copied from github.com/ente/ente at commit
`d7115b1ee4e7a98908d029923ed864e3328ae2b9` (header in each file):

- `internal/entecrypto/stream.go` ← `cli/internal/crypto/stream.go`
- `internal/entecrypto/utils.go` ← `cli/internal/crypto/utils.go`
- `internal/entecrypto/crypto.go` ← `cli/internal/crypto/crypto.go` and
  `crypto_native.go`, trimmed
- `internal/ente` follows `cli/internal/api` (request and response shapes)
  and `cli/pkg/live_photo.go` (the zip's `image.*`/`video.*` entries).

To re-diff against a newer commit:

```sh
OLD=d7115b1ee4e7a98908d029923ed864e3328ae2b9 NEW=<commit>
for f in cli/internal/crypto/{stream,utils,crypto,crypto_native}.go cli/internal/api/{login,login_type,collection,files}.go cli/pkg/live_photo.go; do
  for c in $OLD $NEW; do gh api "repos/ente/ente/contents/$f?ref=$c" --jq .content | base64 -d > "/tmp/$c-$(basename $f)"; done
  diff -u "/tmp/$OLD-$(basename $f)" "/tmp/$NEW-$(basename $f)"
done
```

Port what changed, update the commit in the headers and here, and run the
tests (the fake museum encrypts the way the apps do: change it too if the
format moves). Ente's file chunk size (4 MiB) is what `seek.go` relies on.
