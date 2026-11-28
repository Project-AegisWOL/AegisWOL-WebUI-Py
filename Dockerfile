FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AEGISWOL_WEBUI_CONFIG_PATH=/etc/aegiswol-webui/config.yaml

RUN groupadd -r aegiswol-webui && useradd -r -g aegiswol-webui -d /var/lib/aegiswol-webui -s /sbin/nologin aegiswol-webui \
    && mkdir -p /etc/aegiswol-webui /var/lib/aegiswol-webui \
    && chown -R aegiswol-webui:aegiswol-webui /etc/aegiswol-webui /var/lib/aegiswol-webui \
    && chmod 0700 /etc/aegiswol-webui /var/lib/aegiswol-webui

WORKDIR /app
COPY pyproject.toml README.md LICENSE THIRD_PARTY_NOTICES.md ./
COPY src ./src

RUN pip install --no-cache-dir .

USER aegiswol-webui
EXPOSE 8090

ENTRYPOINT ["aegiswol-webui", "serve"]
