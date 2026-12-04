# syntax=docker/dockerfile:1.7
# Multi-stage production build for QSAFE Quantum-Safe Platform (Go 1.26 FIPS 203 / Hybrid TLS 1.3)

FROM golang:1.26-alpine AS builder
WORKDIR /src

COPY go.mod ./
COPY configs ./configs
COPY pkg ./pkg
COPY sdk ./sdk
COPY cmd ./cmd

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFIPS140=v1.0.0 \
    go build -trimpath -ldflags="-s -w" -o /out/qsafe-platform ./cmd/qsafe-platform

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app

ENV GODEBUG=fips140=on

COPY --from=builder /out/qsafe-platform /app/qsafe-platform
COPY --from=builder /src/configs/crypto_policy.json /app/configs/crypto_policy.json

EXPOSE 8080
USER nonroot:nonroot

ENTRYPOINT ["/app/qsafe-platform"]
CMD ["--ui", "0.0.0.0:8080", "--policy", "/app/configs/crypto_policy.json", "--driver", "simulated"]
