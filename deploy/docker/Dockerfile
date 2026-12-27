# syntax=docker/dockerfile:1
#
# siptrace 全功能单镜像（server / agent / standalone / replay 共用同一二进制）。
# M12.2 起另有角色分离镜像（更小、最小化采集端部署）：
#   - server 镜像：deploy/docker/Dockerfile.server（gRPC + Web + HEP + AI）
#   - agent 镜像：deploy/docker/Dockerfile.agent（仅抓包上报，无 Web/AI/存储依赖）
# 角色分离镜像的构建走同一构建缓存（共享 build 阶段逻辑）。
#
# 构建（在仓库根目录，构建阶段需要联网装 libpcap-dev 和拉 Go 模块）：
#   docker build --network host -f deploy/docker/Dockerfile -t siptrace:lab .
#
# --network host 是给 apt / go mod download 用的：实验用的 CentOS 7 上
# Docker 容器默认出网被拦（宿主能出网、容器不能），host 网络可绕过。
#
# live 抓包依赖 libpcap（CGO）。运行阶段不装 apt 包，直接从构建阶段
# 拷 libpcap.so.0.8，镜像在无外网的机器上也能跑。

FROM golang:1.27-bookworm AS build

ARG GOPROXY=https://goproxy.cn,direct
ENV GOPROXY=${GOPROXY}
ENV CGO_ENABLED=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcap-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Debian 12 的 libpcap 带 dbus 支持，运行期还依赖 libdbus/libsystemd 等一串
# 共享库；运行阶段不装 apt，直接把闭包拷进去（不含 glibc/ld-linux）。
RUN go build -trimpath -ldflags "-s -w" -o /out/siptrace ./cmd/siptrace \
 && go build -trimpath -ldflags "-s -w" -o /out/siptrace-server ./cmd/siptrace-server \
 && go build -trimpath -ldflags "-s -w" -o /out/siptrace-agent ./cmd/siptrace-agent \
 && mkdir -p /out/libpcap \
 && cp -a /usr/lib/x86_64-linux-gnu/libpcap.so* /out/libpcap/ \
 && for lib in libdbus-1.so.3 libsystemd.so.0 libcap.so.2 \
              libgcrypt.so.20 liblzma.so.5 libzstd.so.1 liblz4.so.1 libgpg-error.so.0; do \
        cp -a /usr/lib/x86_64-linux-gnu/${lib}* /out/libpcap/ 2>/dev/null || true; \
    done

FROM debian:bookworm-slim

# ca-certificates：AI 诊断走 https 端点时校验服务端证书（缺它必报
# x509: certificate signed by unknown authority）。镜像内 apt 不可用时，
# 自建 CA 见 docs/09 §1.3「私有 CA / 自签证书」。
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && update-ca-certificates

COPY --from=build /out/siptrace /usr/local/bin/siptrace
COPY --from=build /out/libpcap/ /usr/lib/x86_64-linux-gnu/
COPY deploy/docker/agent-entrypoint.sh /usr/local/bin/agent-entrypoint.sh
RUN chmod +x /usr/local/bin/agent-entrypoint.sh

# SQLite / 证据环默认落在卷里；compose 把 /var/lib/siptrace 挂到宿主机。
VOLUME ["/var/lib/siptrace"]
WORKDIR /var/lib/siptrace

# server 用法：docker run ... siptrace:lab server -config /etc/siptrace/server.yaml
# agent 用法（M4 sidecar）：compose 用 network_mode: container:<组件容器>，
#   command 覆盖为 agent -config /etc/siptrace/agents/<组件>.yaml（抓 eth0）。
# agent-entrypoint.sh 是 M3 宿主 veth 模式的 legacy 入口，新部署不再使用。
ENTRYPOINT ["/usr/local/bin/siptrace"]
