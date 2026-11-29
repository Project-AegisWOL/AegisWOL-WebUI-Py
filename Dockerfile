FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AEGISWOL_WEBUI_CONFIG_PATH=/etc/aegiswol-webui/config.yaml

# Fixed numeric UID/GID, matching the AegisWOL Server image and the owner used
# by scripts/compose-init.sh. A dynamic system UID made bind-mounted 0600
# config files unreadable and differed between machines.
RUN groupadd -g 10001 aegiswol-webui \
    && useradd -u 10001 -g 10001 -M -d /var/lib/aegiswol-webui -s /sbin/nologin aegiswol-webui \
    && mkdir -p /etc/aegiswol-webui /var/lib/aegiswol-webui \
    && chown -R 10001:10001 /etc/aegiswol-webui /var/lib/aegiswol-webui \
    && chmod 0700 /etc/aegiswol-webui /var/lib/aegiswol-webui

WORKDIR /app
COPY pyproject.toml README.md LICENSE THIRD_PARTY_NOTICES.md ./
COPY src ./src

RUN pip install --no-cache-dir .

USER 10001:10001
EXPOSE 8090

ENTRYPOINT ["aegiswol-webui", "serve"]
