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
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} GOAMD64=v1 go build -trimpath \
    -ldflags "-s -w -X github.com/ai-builder/controller/internal/agentplatform.BuildVersion=${APP_VERSION} -X github.com/ai-builder/controller/internal/agentplatform.BuildChannel=${APP_CHANNEL} -X github.com/ai-builder/controller/internal/agentplatform.BuildCommit=${APP_COMMIT} -X github.com/ai-builder/controller/internal/agentplatform.BuildTime=${BUILD_TIME}" \
    -o /controller ./cmd/controller

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /controller /controller
ENV AI_BUILDER_HTTP_ADDR=0.0.0.0:24000
ENV AI_BUILDER_STATE_FILE=/data/controller.json
EXPOSE 24000
ENTRYPOINT ["/controller"]
