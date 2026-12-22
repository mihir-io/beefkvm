FROM docker.io/library/golang:1.26-alpine AS build
RUN apk add --no-cache upx
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/beefkvm/ ./cmd/beefkvm/
COPY internal/ ./internal/
RUN mkdir -p /out/tmp && chmod 1777 /out/tmp \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o /out/beefkvm ./cmd/beefkvm \
    && upx --best --lzma --no-progress /out/beefkvm \
    && upx -t /out/beefkvm

FROM scratch
COPY --from=build /out/ /
USER 65532:65532
EXPOSE 8080/tcp
ENTRYPOINT ["/beefkvm"]
CMD ["--listen", "0.0.0.0:8080"]
