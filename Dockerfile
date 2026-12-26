FROM golang:1.22-alpine AS build
WORKDIR /src
COPY . .
RUN go mod tidy && CGO_ENABLED=0 go build -o /gomonitor ./cmd/gomonitor
FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=build /gomonitor /gomonitor
ENTRYPOINT ["/gomonitor"]
