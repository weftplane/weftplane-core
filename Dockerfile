# Phase 1 skeleton image: static Go build into a distroless runtime.
# Base images digest-pinned 2026-11-17 (scaffold review L-1).

# --- build ---
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
ARG TARGETOS
ARG TARGETARCH
# go.sum is required: module verification runs -mod=readonly and the module
# graph has carried third-party deps since Phase 2 (scaffold-era COPY predates them).
COPY go.mod go.sum ./
COPY cmd/ cmd/
COPY internal/ internal/
# git is needed for the GOPRIVATE direct fetch: proxy.golang.org serves no
# private modules, so github.com/weftplane/* resolves via git clone.
RUN apk add --no-cache git
ENV GOPRIVATE=github.com/weftplane/*
# Private module access mirrors ci.yml: the scoped WEFTPLANE_MODULES_TOKEN
# arrives as a build secret and is consumed via transient git config inside
# this RUN only (never a layer). An absent secret is a loud failure at the
# fetch — the same contract as ci.yml's soft-skip notice.
RUN --mount=type=secret,id=modules_token \
    if [ -s /run/secrets/modules_token ]; then \
      export GIT_CONFIG_COUNT=1 \
             GIT_CONFIG_KEY_0="url.https://x-access-token:$(cat /run/secrets/modules_token)@github.com/weftplane/.insteadOf" \
             GIT_CONFIG_VALUE_0="https://github.com/weftplane/"; \
    fi; \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags='-s -w' -o /out/weftplane-core ./cmd/core

# --- run ---
# Distroless + nonroot: no shell, no package manager, minimal attack surface.
# No HEALTHCHECK instruction: liveness/readiness are Kubernetes HTTP probes
# (/healthz, /readyz) configured in chart/templates/deployment.yaml.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/weftplane-core /weftplane-core
# Ops port hosting /healthz and /readyz (docs/design-core.md §9).
EXPOSE 8081
USER nonroot:nonroot
ENTRYPOINT ["/weftplane-core"]
