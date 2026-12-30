FROM docker.io/library/golang:1.26-alpine AS build
RUN apk add --no-cache upx
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/beefkvm/ ./cmd/beefkvm/
COPY internal/ ./internal/
RUN mkdir -p /out/tmp /out/state && chmod 1777 /out/tmp \
    && chown 65532:65532 /out/state && chmod 0700 /out/state \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o /out/beefkvm ./cmd/beefkvm \
    && upx --best --lzma --no-progress /out/beefkvm \
    && upx -t /out/beefkvm

FROM scratch
COPY --from=build /out/ /
USER 65532:65532
ENV BEEFKVM_REMEMBER_FILE=/state/remembered-device
VOLUME ["/state"]
EXPOSE 8080/tcp 8443/tcp
ENTRYPOINT ["/beefkvm"]
CMD ["--listen", "0.0.0.0:8080", "--tls-listen", "0.0.0.0:8443", "--https-port", "443"]
