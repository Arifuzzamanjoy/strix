# Minimal image for the DSPy benchmark adapter: Python, DSPy (MIT) and requests, plus the
# agent script. The agent runs only inside the harness fence; it reaches the target and the
# model through the gateway. Build once:
#   make dspy-image        (records the agent source hash; plain docker build also works)
FROM python:3.12-slim
RUN pip install --no-cache-dir "dspy>=2.5.0" "requests>=2.32.0"
COPY dspy-agent/runner.py /agent/runner.py
# The agent's source lives in the image, so a pull that changes runner.py leaves a stale image
# behind and the benchmark silently keeps running the old agent. The build records the source
# hash here and the adapter refuses to start when it no longer matches the file on disk.
ARG RUNNER_SHA256=""
LABEL runner_sha256=$RUNNER_SHA256
ENTRYPOINT ["python", "/agent/runner.py"]
