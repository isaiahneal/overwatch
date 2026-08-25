FROM node:26.7.0-alpine@sha256:aadf416b2cdce311a8811ba3f0608a61b77dbf997500e2eafe781b51f6a0b019 AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.27.0-alpine@sha256:4c9fe60190a2a3350ddc51de80d0224b8a6698d12bdfc999fee45ea9d6c46dbc AS go
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/isaiahneal/overwatch/internal/version.Version=1.1.0" -o /out/overwatch-server ./cmd/overwatch-server

FROM alpine:3.23@sha256:fd791d74b68913cbb027c6546007b3f0d3bc45125f797758156952bc2d6daf40
RUN apk add --no-cache ca-certificates nmap && addgroup -S overwatch && adduser -S -G overwatch overwatch
WORKDIR /app
COPY --from=go /out/overwatch-server /usr/local/bin/overwatch-server
COPY --from=web /src/web/dist ./web/dist
COPY docs/api/openapi.yaml ./docs/api/openapi.yaml
RUN mkdir -p /app/data/tls && chown -R overwatch:overwatch /app/data
USER overwatch
EXPOSE 7842
ENTRYPOINT ["/usr/local/bin/overwatch-server"]
