# syntax=docker/dockerfile:1
# Dev tool only (the Pi runs a plain binary under systemd). Build context: repo root.
#   docker build --target test -f dev/docker/Dockerfile .
#   docker build --target artifact --platform linux/arm64 -o bin/linux-arm64 -f dev/docker/Dockerfile .
ARG GO_VERSION=1.27

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION} AS deps
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

# Vet + tests on Linux. The archtest shells out to `go list`, so never rely on the test cache.
FROM deps AS test
COPY . .
RUN go vet ./... && go test -count=1 ./...

# Cross-compile for the target platform (arm64 for the Pi, amd64 for a thin client).
FROM deps AS build
COPY . .
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -o /out/portier ./internal/app

FROM scratch AS artifact
COPY --from=build /out/portier /portier
