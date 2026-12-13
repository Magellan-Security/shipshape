# Shipshape in a container, built from source. No image is published: build it yourself
# from the Git repository (see Install in README.md), for example
#
#   docker build -t shipshape https://github.com/Magellan-Security/shipshape.git
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/out" shipshape demo --no-pdf
#
# Both images are pinned by digest (Dependabot keeps them current). The Debian releases
# match: rust:*-trixie builds against the glibc that distroless cc-debian13 ships.

FROM rust:1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS build
WORKDIR /src
COPY . .
# The runtime image has no shell, so the empty /out is made here, inside /rootfs: COPY of a
# folder copies what is in it, so only a parent keeps /out's own mode. It is 1777 like /tmp,
# so any --user can write to it; Shipshape keeps its own folders 0700 and its files 0600.
RUN cargo build --release --locked \
 && cp target/release/shipshape /shipshape \
 && mkdir -p /rootfs/out && chmod 1777 /rootfs/out

# distroless cc: glibc and libgcc only, no shell or package manager. The binary links
# glibc dynamically and carries its own CA roots (webpki-roots), so nothing else is needed.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
LABEL org.opencontainers.image.title="shipshape" \
      org.opencontainers.image.description="A read-only security audit of a GitHub organization, with a self-contained HTML report" \
      org.opencontainers.image.source="https://github.com/Magellan-Security/shipshape" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /shipshape /usr/local/bin/shipshape
# Reports land in /out: mount a host directory there. Without a mount the files are
# written inside the container and removed with it.
COPY --from=build /rootfs/ /
WORKDIR /out
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/shipshape"]
CMD ["--help"]
