FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl openssl python3 ca-certificates xz-utils \
    && rm -rf /var/lib/apt/lists/*
ARG ZIG_VER=0.13.0
RUN ARCH=$(uname -m) && curl -fsSL "https://ziglang.org{ZIG_VER}/zig-linux-${ARCH}-${ZIG_VER}.tar.xz" -o /tmp/zig.tar.xz \
    && tar -xf /tmp/zig.tar.xz -C /usr/local && ln -s "/usr/local/zig-linux-${ARCH}-${ZIG_VER}/zig" /usr/local/bin/zig \
    && rm /tmp/zig.tar.xz
WORKDIR /app
COPY . .
RUN zig build -Doptimize=ReleaseSafe
ENV SPY_PORT=8250
EXPOSE 8250
ENTRYPOINT ["/app/zig-out/bin/vpi-spy"]
