# The base image by digest, so every build starts from the same files.
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

# Base toolset agents commonly reach for. The sandbox is default-deny
# egress, so the agent can't apt/pip/npm-install at runtime; tools have to
# be here at build time. No build-essential: compilation-heavy work belongs
# in a custom image (redan image import, or a devcontainer).
RUN apt-get update -qq && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      ca-certificates curl wget git iproute2 openssh-client gnupg \
      ripgrep fd-find jq unzip less vim procps tmux \
      python3 python3-pip xz-utils && \
    ln -sf "$(command -v fdfind)" /usr/local/bin/fd && \
    rm -rf /var/lib/apt/lists/*

# Node.js from the official tarball, checked against its sha256 from
# https://nodejs.org/dist/v22.23.5/SHASUMS256.txt
ARG NODE_VERSION=22.23.5
RUN case "$(dpkg --print-architecture)" in \
      amd64) arch=x64; sum=cdeb8670a0c81f51b4dc4ac61919f9b1ad917b304bf8221eb939570663d240f8 ;; \
      arm64) arch=arm64; sum=2babb9eb5264860d540849f4b064a6fbdebcdc323657d9d382ce23d313fd5e09 ;; \
      *) echo "no Node.js checksum for $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac && \
    curl -fsSLo /tmp/node.tar.xz "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${arch}.tar.xz" && \
    echo "${sum}  /tmp/node.tar.xz" | sha256sum -c - && \
    tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 --no-same-owner && \
    rm /tmp/node.tar.xz

# opencode, plus WebSocket/CDP clients so `--browser` tasks can drive
# Chrome without reinventing a WebSocket from raw sockets: `ws` is what
# agents reach for by default, chrome-remote-interface is the higher-level
# CDP client. The exact versions are in package.json, and every
# dependency's version and hash in package-lock.json. NODE_PATH, which
# redan sets, points at /opt/agent/node_modules.
COPY package.json package-lock.json /opt/agent/
RUN cd /opt/agent && npm ci --omit=dev --no-audit --no-fund && \
    ln -s /opt/agent/node_modules/.bin/opencode /usr/local/bin/opencode

# Non-root user (ubuntu:24.04 ships with ubuntu:1000, remove it first)
RUN userdel -r ubuntu 2>/dev/null; \
    groupdel ubuntu 2>/dev/null; \
    groupadd --gid 1000 dev && \
    useradd --uid 1000 --gid 1000 -m -s /bin/bash dev && \
    mkdir -p /workspace && chown dev:dev /workspace

USER dev
WORKDIR /workspace
CMD ["opencode"]
