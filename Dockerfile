# Mycoria's container image, which CI publishes for each release as
# ghcr.io/mycoria/mycoria; the README says how to run it. It packs the Linux
# release binaries, so that it runs the binary of the release, with the
# checksum in its SHA256SUMS. Build the binaries first with `just release`,
# then the image with `docker build .` for the platform of the local Docker, or
# with `docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 .`
# for every Linux platform of the releases.
#
# The base images are pinned by digest, which Dependabot updates.

# The runtime image has no shell, so this stage makes the directory for the
# config, the identity and the state, which belongs to the user that runs the
# router and is private to it. It only makes a directory, so it runs on the
# platform of the build, without emulation. Copying /out to / gives /var and
# /var/lib the mode and owner of their copies here, which the umask keeps
# those of the runtime image: 0755 and root.
FROM --platform=$BUILDPLATFORM gcr.io/distroless/static-debian13:debug@sha256:a97e59debfbb00f104068c1de7d9c6d4163abc117d437d97797ba31b14e9ce9f AS dirs
SHELL ["/busybox/sh", "-c"]
RUN umask 022 && \
    mkdir -p /out/var/lib/mycoria && \
    chown 65532:65532 /out/var/lib/mycoria && \
    chmod 0700 /out/var/lib/mycoria

# Distroless static holds what the static binary needs besides itself: the CA
# certificates, with which `mycoria config generate` looks up the country, the
# time zone data and the user nonroot (65532).
FROM gcr.io/distroless/static-debian13:latest@sha256:4c2cd1dee442c9a99924a378c7c126fac8fef14771579ef567c3f2bdd7a5122a

# Set by BuildKit from the platform of the image: amd64, arm64, or arm and v7.
ARG TARGETARCH
ARG TARGETVARIANT
# Set by CI to the release's tag, commit and commit time.
ARG VERSION
ARG REVISION
ARG CREATED

LABEL org.opencontainers.image.title="Mycoria" \
      org.opencontainers.image.description="The Mycoria router: an open and secure overlay network" \
      org.opencontainers.image.url="https://mycoria.org" \
      org.opencontainers.image.documentation="https://github.com/mycoria/mycoria#container-image" \
      org.opencontainers.image.source="https://github.com/mycoria/mycoria" \
      org.opencontainers.image.licenses="BSD-3-Clause" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION" \
      org.opencontainers.image.created="$CREATED"

COPY --from=dirs /out/ /
COPY --chmod=0755 cmd/mycoria/dist/mycoria_linux_${TARGETARCH}${TARGETVARIANT} /usr/local/bin/mycoria

# The router runs as nonroot, which is enough for a router that only forwards
# for others (system.disable_tun). A TUN device needs root and CAP_NET_ADMIN:
# run the container with --user 0:0, see the README.
USER 65532:65532
VOLUME /var/lib/mycoria
ENTRYPOINT ["/usr/local/bin/mycoria", "--dir", "/var/lib/mycoria"]
CMD ["run"]
