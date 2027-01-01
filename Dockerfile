# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/RPCU/ente-immich/cmd.Version=${VERSION} -X github.com/RPCU/ente-immich/cmd.Commit=${COMMIT}" \
      -o /out/ente-immich .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ente-immich /ente-immich
EXPOSE 8080 8081
USER 65532:65532
ENTRYPOINT ["/ente-immich"]
CMD ["serve"]
