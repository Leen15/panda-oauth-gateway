# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.26.11-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/panda-oauth-gateway ./cmd/gateway

FROM alpine:3.23
RUN apk add --no-cache ca-certificates && addgroup -S gateway && adduser -S gateway -G gateway
COPY --from=build /out/panda-oauth-gateway /usr/local/bin/panda-oauth-gateway
USER gateway
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/panda-oauth-gateway"]
