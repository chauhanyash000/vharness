# Build from the vharness/ folder:  docker compose build
# One image per trust zone, built from the same base. Each copies only the files it needs.
FROM python:3.11-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN groupadd --system --gid 10001 vh \
 && useradd --system --uid 10001 --gid vh --no-create-home --shell /usr/sbin/nologin vh
WORKDIR /app

# ── harness: the trusted zone. Holds the signing key, the data credential and the data. No outbound network. ──
FROM base AS harness
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt
COPY policy.py harness.py tools.py sandbox_child.py anchor.py webutil.py harness_server.py /app/
COPY policy.json /config/policy.json
RUN mkdir -p /state /work /data && chown vh:vh /state /work
USER vh
ENV HARNESS_HOST=0.0.0.0 HARNESS_PORT=8010 HARNESS_STATE=/state KEY_FILE=/state/key.json \
    WORK_ROOT=/work DATA_DIR=/data POLICY_FILE=/config/policy.json SANDBOX_URL=http://sandbox:8020
EXPOSE 8010
CMD ["python", "harness_server.py"]

# ── sandbox: runs agent-written code. No network, no data, no keys. Only the shared /work volume. ──
FROM base AS sandbox
COPY requirements-sandbox.txt /tmp/requirements-sandbox.txt
RUN grep -v '^\s*#' /tmp/requirements-sandbox.txt | grep -q . \
    && pip install --no-cache-dir -r /tmp/requirements-sandbox.txt || true
COPY sandbox_service.py sandbox_child.py webutil.py /app/
RUN mkdir -p /work && chown vh:vh /work
USER vh
ENV SANDBOX_HOST=0.0.0.0 SANDBOX_PORT=8020 WORK_ROOT=/work
EXPOSE 8020
CMD ["python", "sandbox_service.py"]

# ── app: the untrusted zone. Agents, UI, the checker. The only service with internet access. ──
FROM base AS app
# policy.py/harness.py/tools.py/sandbox_child.py are copied only so the checker can compare the code measurement.
COPY app_server.py agents.py llm.py scaledown.py envfile.py webutil.py verify.py anchor.py \
     policy.py harness.py tools.py sandbox_child.py /app/
COPY static /app/static
COPY policy.json /config/policy.json
USER vh
ENV APP_HOST=0.0.0.0 APP_PORT=8000 HARNESS_URL=http://harness:8010 POLICY_FILE=/config/policy.json
EXPOSE 8000
CMD ["python", "app_server.py"]
