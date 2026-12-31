FROM ghcr.io/astral-sh/uv@sha256:d3b601f0c7b118bc1753febf7c41cc80981df678445e0254284eecf84db79a7d AS uv
FROM ghcr.io/jdx/mise@sha256:e1f5580ab239e3eee23fddfcc3c0695c59e9de6a54607d73f9389d13fa73d455 AS mise
FROM node@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20
COPY --from=uv /uv /uvx /usr/local/bin/
COPY --from=mise /usr/local/bin/mise /usr/local/bin/
RUN apt-get update --error-on=any && apt-get install -y --no-install-recommends \
    bash bubblewrap ca-certificates curl git make openssh-client procps ripgrep unzip xz-utils \
    && rm -rf /var/lib/apt/lists/* \
    && UV_PYTHON_BIN_DIR=/usr/local/bin uv python install --default -i /opt/python 3.14.10 \
    && npm install --no-audit --no-fund -g @openai/codex@0.180.0 \
    && npm cache clean --force \
    && mkdir -p /home/node/dev && chown node:node /home/node/dev
USER node
WORKDIR /home/node
ENV HOME=/home/node
RUN python3 --version && mise --version && uv --version && codex --version
