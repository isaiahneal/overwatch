FROM node:26.13.1-alpine@sha256:6bd9ab43c0ec0190ca7b2d193906cb8b7edf6e7f4afa43ddeccd6452710bffb5 AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json web/.npmrc ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS go
ARG VERSION=development
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN rm -rf internal/api/webdist && mkdir -p internal/api/webdist
COPY --from=web /src/web/dist/ ./internal/api/webdist/
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/isaiahneal/overwatch/internal/version.Version=${VERSION}" -o /out/overwatch-server ./cmd/overwatch-server \
    && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/isaiahneal/overwatch/internal/version.Version=${VERSION}" -o /out/overwatch-sensor-replay ./cmd/overwatch-sensor

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS sensor-replay
ARG VERSION=development
LABEL org.opencontainers.image.title="Overwatch replay sensor" \
      org.opencontainers.image.version="${VERSION}"
RUN apk add --no-cache ca-certificates && addgroup -S overwatch && adduser -S -G overwatch overwatch
WORKDIR /app
COPY --from=go /out/overwatch-sensor-replay /usr/local/bin/overwatch-sensor-replay
RUN mkdir -p /app/data/spool && chown -R overwatch:overwatch /app/data
USER overwatch
ENTRYPOINT ["/usr/local/bin/overwatch-sensor-replay"]

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS server
ARG VERSION=development
LABEL org.opencontainers.image.title="Overwatch" \
      org.opencontainers.image.version="${VERSION}"
RUN apk add --no-cache ca-certificates nmap && addgroup -S overwatch && adduser -S -G overwatch overwatch
WORKDIR /app
COPY --from=go /out/overwatch-server /usr/local/bin/overwatch-server
RUN mkdir -p /app/data/tls && chown -R overwatch:overwatch /app/data
USER overwatch
EXPOSE 7842
ENTRYPOINT ["/usr/local/bin/overwatch-server"]
