FROM golang:1.27.1-bookworm@sha256:648f440f42a0958804efb24df176f806f9d353b41f1c0627f666428e40310f6b AS builder

WORKDIR /app

# Install dependencies for ebpf compilation
# clang -target bpf searches /usr/include only: on amd64 gcc-multilib fills it; on arm64 (the DGX Spark, 12-14) the CPU's
# own folder's asm, sys, bits and gnu headers are linked there
RUN apt update \
    && case "$(dpkg --print-architecture)" in amd64) extra=gcc-multilib ;; *) extra=linux-libc-dev ;; esac \
    && apt install --no-install-recommends -y clang llvm libbpf-dev $extra \
    && for d in asm sys bits gnu; do [ -e "/usr/include/$d" ] || ln -s "/usr/include/$(uname -m)-linux-gnu/$d" "/usr/include/$d"; done \
    && rm -rf /var/lib/apt/lists/*

RUN go install github.com/swaggo/swag/cmd/swag@v1.8.12

# Tossi-libs (go.mod: replace => ../tossi-libs) is a second input of the build:
#   docker build --build-context tossilibs=<path to Tossi-libs> ...
COPY --from=tossilibs . /tossi-libs
COPY go.mod go.sum ./
COPY cmd cmd

ARG BPF_ENABLE_LOG "0"
ARG BPF_ENABLE_ROUTE_CACHE "0"
RUN BPF_CFLAGS="" \
    && if [ "$BPF_ENABLE_LOG" = "1" ]; then BPF_CFLAGS="$BPF_CFLAGS -DENABLE_LOG"; fi \
    && if [ "$BPF_ENABLE_ROUTE_CACHE" = "1" ]; then BPF_CFLAGS="$BPF_CFLAGS -DENABLE_ROUTE_CACHE"; fi \
    && BPF_CFLAGS=$BPF_CFLAGS go generate -v ./cmd/...
# the version and build the TossiCore start line names (set by the image build)
ARG TOSSI_LDFLAGS
RUN CGO_ENABLED=0 go build -v -ldflags "${TOSSI_LDFLAGS}" -o bin/eupf ./cmd/

FROM alpine:3.24 AS runtime

ARG VERSION=dev
ARG VCS_REF=unknown
LABEL org.opencontainers.image.version="${VERSION}" \
    org.opencontainers.image.revision="${VCS_REF}" \
    org.opencontainers.image.title="eupf" \
    org.opencontainers.image.description="TOSSI Core eBPF UPF" \
    org.opencontainers.image.vendor="TOSSI" \
    org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /app/bin/ /app/bin/
COPY --from=builder /app/cmd/docs/swagger.* /app/
COPY --from=builder /app/cmd/ebpf/zeroentrypoint_bpf.o /app/
COPY ./entrypoint.sh /app/bin/entrypoint.sh

# CMD is overridden if arguments are passed.
ENTRYPOINT [ "sh", "/app/bin/entrypoint.sh" ]
