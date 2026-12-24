# Multi-stage build for the Viaduct binaries. The runtime stage carries curl,
# iproute2 (tc netem) and openssl so the same image can be the relay, agent,
# client, deterministic origin or the end-to-end test driver in CI.
FROM golang:1.26.12-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
ARG VERSION=0.2.0-dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w \
      -X github.com/hassan200503/viaduct/internal/version.Version=${VERSION} \
      -X github.com/hassan200503/viaduct/internal/version.Commit=${COMMIT} \
      -X github.com/hassan200503/viaduct/internal/version.BuildDate=${BUILD_DATE}" \
      -o /out/viaduct ./cmd/viaduct \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/viaduct-origin ./cmd/viaduct-origin

FROM alpine:3.20
RUN apk add --no-cache ca-certificates curl iproute2 openssl bash coreutils netcat-openbsd
COPY --from=build /out/viaduct /usr/local/bin/viaduct
COPY --from=build /out/viaduct-origin /usr/local/bin/viaduct-origin
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY docker/e2e-test.sh /usr/local/bin/e2e-test.sh
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/e2e-test.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
