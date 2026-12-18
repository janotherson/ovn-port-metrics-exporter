FROM --platform=$BUILDPLATFORM golang:1.25.5 AS build
WORKDIR /src
ARG TARGETOS=linux
ARG TARGETARCH
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY}
# Binary version stamped into the exporter (see main.go); CI passes
# --build-arg VERSION=<tag or git-sha>, local builds default to dev.
ARG VERSION=dev
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X 'main.version=${VERSION}'" -o /out/ovn-port-metrics-exporter .

FROM scratch

LABEL org.opencontainers.image.title="ovn-port-metrics-exporter" \
      org.opencontainers.image.description="Prometheus exporter for OVN logical router and VM port metrics" \
      org.opencontainers.image.source="https://github.com/janotherson/ovn-port-metrics-exporter" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=build /out/ovn-port-metrics-exporter /ovn-port-metrics-exporter

# Runs against the host OVS/OVN unix sockets (or tcp endpoints); needs host
# networking to reach them and to expose the metrics port.
EXPOSE 10555

USER 65534:65534

ENTRYPOINT ["/ovn-port-metrics-exporter"]
# The SB endpoint is auto-discovered from OVS external_ids:ovn-remote;
# mount /run/openvswitch (db.sock + <bridge>.mgmt) or pass
# --ovn.sb-endpoint explicitly.
CMD ["--ovs.rundir=/run/openvswitch", \
     "--web.listen-address=:10555"]
