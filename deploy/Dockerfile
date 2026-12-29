# Author: Rajib Dash
# Description: Container image for the isolated Security Hub command-line tools.
# Build from the root of an extracted delivery package:
#   docker build -f deploy/Dockerfile -t security-hub:0.1.0 .
FROM python:3.12-slim

WORKDIR /app
COPY packages/*.whl /tmp/packages/
RUN python -m pip install --no-cache-dir --no-index --no-deps /tmp/packages/*.whl \
    && rm -r /tmp/packages \
    && useradd --uid 10001 --no-create-home hub \
    && install -d -o hub -g hub /data
COPY examples/ examples/
COPY models/ models/

USER hub
VOLUME /data
CMD ["security-hub-run-ota", "examples/ota_packet_scenario.json", "--demo-context", "--no-pacing", "--output-dir", "/data/ota"]
