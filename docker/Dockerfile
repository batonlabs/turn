# The image published with each release: the static musl build of
# turn-server and nothing else. The release workflow unpacks each
# architecture's binary into docker/<arch>/ before building, so nothing
# is compiled here (and no emulation is needed for arm64).
FROM scratch
ARG TARGETARCH
COPY --chmod=755 ${TARGETARCH}/turn-server /turn-server
# nobody. With host networking it cannot bind a port below 1024, so
# TLS on 443 needs --user 0 (see README.md, Docker).
USER 65534:65534
EXPOSE 3478/udp 3478/tcp
ENTRYPOINT ["/turn-server"]
