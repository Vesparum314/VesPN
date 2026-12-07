# The panel image plus what only the tests need: FastAPI's TestClient wants httpx.
# Built by tests/run.sh (BASE = the panel image it builds from the repo's Dockerfile).
ARG BASE=vespn-panel
FROM ${BASE}
RUN pip install --no-cache-dir httpx
