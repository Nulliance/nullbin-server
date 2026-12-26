# Nullbin container image.
#
# Reproducible: pinned base images (by digest), pinned Node/Go versions, the
# committed npm lockfile, -trimpath, -buildvcs=false and fixed -ldflags.
# The same commit and VERSION always produce the same binary and bundles.
#
#   docker build -t nullbin .
#   docker build --target artifacts --build-arg VERSION=v1.2.3 --output type=local,dest=out .
#   docker buildx build --platform linux/amd64,linux/arm64 ...   (multi-arch)
#
# The build stages run on the build machine's own platform; Go cross-compiles
# for the target, so arm64 images need no emulation. The frontend bundles
# are platform independent.
#
# Run with a read-only root filesystem; only /data is writable:
#   docker run --read-only --cap-drop ALL --security-opt no-new-privileges \
#     -p 127.0.0.1:8080:8080 -v nullbin-data:/data nullbin
# For a complete HTTPS deployment, see deploy/ and the README.

ARG VERSION=dev

# --- frontend bundles -------------------------------------------------------
FROM --platform=$BUILDPLATFORM node:26.14.0-alpine@sha256:454d0b047f8c94058fee4e5c4c05c6ff84eb61989321c334cbb6f343f295a9eb AS web
WORKDIR /src
COPY package.json package-lock.json .npmrc ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY tsconfig.json ./
COPY web ./web
ARG API_ORIGIN=
# The website's own address, for the link-preview image (optional).
ARG SITE_ORIGIN=
ARG VERSION
RUN NULLBIN_VERSION="$VERSION" NULLBIN_API_ORIGIN="$API_ORIGIN" NULLBIN_SITE_ORIGIN="$SITE_ORIGIN" npm run build

# Shared pinned Go compiler for the API and both HTTPS deployments.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS go-toolchain
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly

# --- server binary ----------------------------------------------------------
FROM go-toolchain AS go-base
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY sources.go package.json package-lock.json .npmrc tsconfig.json ./
ARG VERSION
ARG TARGETOS
ARG TARGETARCH
RUN mkdir -m 0700 -p /out/data

# The API has no npm build or embedded frontend dependency.
FROM go-base AS api-build
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -tags=api -trimpath -buildvcs=false \
      -ldflags="-s -w -buildid= -X main.version=${VERSION:-dev}" \
      -o /out/nullbin ./cmd/nullbin

# Optional combined binary, retained for local development and releases.
FROM go-base AS go
COPY web ./web
COPY --from=web /src/internal/assets/dist/ ./internal/assets/dist/
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false \
      -ldflags="-s -w -buildid= -X main.version=${VERSION:-dev}" \
      -o /out/nullbin ./cmd/nullbin

# --- release artifacts (binary + bundles), for `--output type=local` ------
FROM scratch AS artifacts
COPY --from=go /out/nullbin /nullbin
COPY --from=web /src/internal/assets/dist/app.js /src/internal/assets/dist/app.css /src/internal/assets/dist/index.html /dist/

# Export only the files to upload to an independent static host.
FROM scratch AS frontend-files
COPY --from=web /src/web/dist/ /

# Export an API binary without installing Node.js.
FROM scratch AS backend-artifacts
COPY --from=api-build /out/nullbin /nullbin

# --- HTTPS proxy -------------------------------------------------------------
# Build Caddy from its own locked module. A proxy build may neither switch
# compilers nor add dependency checksums. Limit parallelism on small hosts.
FROM go-toolchain AS caddy-dist
WORKDIR /src/proxy
COPY deploy/proxy/go.mod deploy/proxy/go.sum deploy/proxy/main.go ./
ARG TARGETOS
ARG TARGETARCH
RUN mkdir -m 0700 -p /state/data /state/config && \
    sha256sum go.mod go.sum > /tmp/inputs && \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -p 2 -trimpath -buildvcs=false \
      -ldflags="-s -w -buildid=" -o /usr/bin/caddy . && \
    sha256sum -c /tmp/inputs

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS proxy
LABEL org.opencontainers.image.title=nullbin
COPY --from=caddy-dist /usr/bin/caddy /usr/bin/caddy
# Certificates and Caddy's state, owned by the non-root user.
COPY --from=caddy-dist --chown=65532:65532 /state/data /data
COPY --from=caddy-dist --chown=65532:65532 /state/config /config
ENV XDG_DATA_HOME=/data XDG_CONFIG_HOME=/config
USER 65532:65532
WORKDIR /srv
EXPOSE 80 443
ENTRYPOINT ["/usr/bin/caddy"]
CMD ["run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]

# The frontend files and the one-server Caddyfile, served by that proxy.
FROM proxy AS frontend
COPY --from=web /src/web/dist/ /srv/
COPY --from=web /src/web/generated/headers.caddy /etc/caddy/headers.caddy
COPY deploy/Caddyfile /etc/caddy/Caddyfile
COPY deploy/caddy/ /etc/caddy/nullbin/

# An API-only image: only Go source is needed to build this target.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS backend
LABEL org.opencontainers.image.title=nullbin
COPY --from=api-build /out/nullbin /nullbin
COPY --from=go-base --chown=65532:65532 /out/data /data
ENV NULLBIN_LISTEN_ADDR=:8080 NULLBIN_DATA_DIR=/data NULLBIN_API_ONLY=true
USER 65532:65532
EXPOSE 8080
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/nullbin", "healthcheck"]
ENTRYPOINT ["/nullbin"]

# CI inspects exactly what each Compose layout would run, without emulation.
FROM scratch AS runtime-binaries
COPY --from=backend /nullbin /nullbin
COPY --from=proxy /usr/bin/caddy /proxy/caddy
COPY --from=frontend /usr/bin/caddy /frontend/caddy

# --- runtime image (default target) ----------------------------------------
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
LABEL org.opencontainers.image.title=nullbin
COPY --from=go /out/nullbin /nullbin
COPY --from=go --chown=65532:65532 /out/data /data
ENV NULLBIN_LISTEN_ADDR=:8080 \
    NULLBIN_DATA_DIR=/data
USER 65532:65532
EXPOSE 8080
VOLUME ["/data"]
# No shell or curl in the image: the binary checks itself.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/nullbin", "healthcheck"]
ENTRYPOINT ["/nullbin"]
