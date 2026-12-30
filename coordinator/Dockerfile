# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/telepat-coord \
    ./cmd/telepat-coord && \
    mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/telepat-coord /telepat-coord
COPY --from=builder --chown=nonroot:nonroot /out/data /data

ENV TELEPAT_LISTEN_ADDR=":8080" \
    TELEPAT_STUN_ADDRS=":3478,:3479" \
    TELEPAT_DATA_DIR="/data"

VOLUME ["/data"]

EXPOSE 8080/tcp
EXPOSE 3478/udp
EXPOSE 3479/udp

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/telepat-coord", "healthcheck"]

USER nonroot:nonroot
ENTRYPOINT ["/telepat-coord"]
CMD ["serve"]
