FROM golang:1.25-alpine AS builder
RUN apk add --no-cache ca-certificates
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /keyinv .

FROM scratch
# Bundle de CAs raiz necessário para validar a cadeia TLS ao usar -host
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /keyinv /keyinv
ENTRYPOINT ["/keyinv"]
