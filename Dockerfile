# Store and agent binaries for the Docker Compose demo (simulated gateways).
# The real agent runs on the gateway itself with the eBPF probes; see README.
FROM rust:1-trixie AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p edge-store -p edge-agent \
 && cp target/release/edge-store target/release/edge-agent target/release/edge-ota target/release/edge-auth /usr/local/bin/

# No system CA bundle needed: wss:// uses the Web PKI roots compiled into the agent.
FROM debian:trixie-slim
COPY --from=build /usr/local/bin/edge-store /usr/local/bin/edge-agent /usr/local/bin/edge-ota /usr/local/bin/edge-auth /usr/local/bin/
COPY deploy/twin /etc/edge-twin
EXPOSE 7070 1884/udp
CMD ["edge-store", "--listen", "0.0.0.0:7070", "--data", "/data"]
