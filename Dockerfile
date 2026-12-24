# No `# syntax=` directive: Docker 27's bundled BuildKit frontend already
# supports RUN --mount=type=cache, and pulling docker/dockerfile:1 breaks
# offline builds.

FROM rust:1-slim-bookworm AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    mkdir -p src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release && mkdir -p /out && cp target/release/mcp-mail /out/

COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    touch src/*.rs \
    && cargo build --release && cp target/release/mcp-mail /out/

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10002 --no-create-home mailmcp \
    && install -d -o 10002 -g 10002 -m 0700 /data

COPY --chmod=0755 --from=build /out/mcp-mail /usr/local/bin/mcp-mail

EXPOSE 8090/tcp
USER 10002
ENTRYPOINT ["/usr/local/bin/mcp-mail"]
