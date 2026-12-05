# The yawast image: the static binary on a minimal base with CA certificates,
# running as an unprivileged user. Built by GoReleaser (see .goreleaser.yaml),
# which puts each platform's binary in the build context under
# $TARGETPLATFORM.
FROM gcr.io/distroless/static-debian12:nonroot
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/yawast /usr/local/bin/yawast
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/yawast"]
CMD ["--help"]
