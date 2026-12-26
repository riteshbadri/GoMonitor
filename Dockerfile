FROM node:20-alpine AS web-build
WORKDIR /web
COPY package.json package-lock.json ./
RUN npm ci
COPY index.html vite.config.ts tsconfig.json ./
COPY src ./src
COPY public ./public
RUN npm run build

FROM golang:1.22-alpine AS go-build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /gomonitor ./cmd/gomonitor

FROM alpine:3.20
RUN apk add --no-cache ca-certificates wget
COPY --from=go-build /gomonitor /gomonitor
COPY --from=web-build /web/dist /web/dist
ENV WEB_ROOT=/web/dist
ENTRYPOINT ["/gomonitor"]
