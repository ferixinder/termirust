# Build from the root of the repository: docker build -f deploy/Dockerfile .
# The compiler runs on the machine that builds, also for the other architecture.
FROM --platform=$BUILDPLATFORM rust:1.100-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS build
ARG TARGETARCH
# Without this the pinned toolchain would be downloaded again with its extra tools.
ENV RUSTUP_TOOLCHAIN=1.100.0
WORKDIR /src
COPY . .
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) cpu=x86_64 package=gcc-x86-64-linux-gnu ;; \
      arm64) cpu=aarch64 package=gcc-aarch64-linux-gnu ;; \
      *) echo "no build for $TARGETARCH"; exit 1 ;; \
    esac; \
    target="$cpu-unknown-linux-gnu"; \
    apt-get update; \
    apt-get install -y --no-install-recommends "$package" "libc6-dev-$TARGETARCH-cross" || \
      apt-get install -y --no-install-recommends gcc libc6-dev; \
    rustup target add "$target" wasm32-unknown-unknown; \
    gcc="$cpu-linux-gnu-gcc"; \
    export "CC_${cpu}_unknown_linux_gnu=$gcc"; \
    export "CARGO_TARGET_$(echo "$cpu" | tr a-z A-Z)_UNKNOWN_LINUX_GNU_LINKER=$gcc"; \
    cargo build --release --locked --package termirust-sync-server --target "$target"; \
    cp "target/$target/release/termirust-sync" /termirust-sync; \
    mkdir -m 700 /data

# Only the program, to run without Docker.
FROM scratch AS program
COPY --from=build /termirust-sync /

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /termirust-sync /termirust-sync
# The list of licenses is only there in releases.
COPY --from=build /src/LICENSE /src/THIRD-PARTY-*.md /
COPY --from=build --chown=65532:65532 /data /data
VOLUME /data
ENV TERMIRUST_SYNC_DATA=/data TERMIRUST_SYNC_LISTEN=0.0.0.0:8443
EXPOSE 8443
HEALTHCHECK --interval=60s --timeout=5s CMD ["/termirust-sync", "health"]
ENTRYPOINT ["/termirust-sync"]
CMD ["serve"]
