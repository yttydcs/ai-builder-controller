FROM --platform=$BUILDPLATFORM golang:1.25 AS build
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG APP_VERSION=dev
ARG APP_CHANNEL=dev
ARG APP_COMMIT=""
ARG BUILD_TIME=""
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
RUN install -d -m 0755 /data && install -d -m 0700 /data/storage
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} GOAMD64=v1 go build -trimpath \
    -ldflags "-s -w -X github.com/ai-builder/controller/internal/buildinfo.BuildVersion=${APP_VERSION} -X github.com/ai-builder/controller/internal/buildinfo.BuildChannel=${APP_CHANNEL} -X github.com/ai-builder/controller/internal/buildinfo.BuildCommit=${APP_COMMIT} -X github.com/ai-builder/controller/internal/buildinfo.BuildTime=${BUILD_TIME}" \
    -o /controller ./cmd/controller

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build --chown=65532:65532 /data /data
COPY --from=build /controller /controller
ENV AI_BUILDER_HTTP_ADDR=0.0.0.0:24000
ENV AI_BUILDER_STORAGE_DIR=/data/storage
EXPOSE 24000
ENTRYPOINT ["/controller"]
