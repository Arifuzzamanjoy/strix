# Minimal image for the DSPy benchmark adapter: Python, DSPy (MIT) and requests, plus the
# agent script. The agent runs only inside the harness fence; it reaches the target and the
# model through the gateway. Build once:
#   docker build -t strix-dspy-agent -f containers/dspy-agent.Dockerfile containers/
FROM python:3.12-slim
RUN pip install --no-cache-dir "dspy>=2.5.0" "requests>=2.32.0"
COPY dspy-agent/runner.py /agent/runner.py
ENTRYPOINT ["python", "/agent/runner.py"]
