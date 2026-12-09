# MyIRTeam core MCP server (myirteam-core) over stdio.
#
# This image runs only the agent-neutral core: intent routing, machine-readable
# workflows, schemas and the report template. It reads no evidence and needs no
# forensic tools. The evidence servers (local-forensic, ir-collect, artifact-forensic)
# run on the analyst's Windows host with the external tools; see README.md.
#
#   docker build -t myirteam-core .
#   docker run -i --rm myirteam-core
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONUTF8=1

WORKDIR /app
COPY requirements.lock.txt requirements.lock.txt
RUN python -m pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.lock.txt

# Only what the core server reads; never evidence, cases, reports or tools.
COPY agent-manifest.json BOOTSTRAP.md LICENSE ./
COPY core-mcp/ core-mcp/
COPY myirteam_common/ myirteam_common/
COPY packages/mcp-evidence-ledger/src/ packages/mcp-evidence-ledger/src/
COPY schemas/ schemas/
COPY templates/ templates/
COPY workflows/ workflows/

RUN useradd --create-home --uid 10001 myirteam
USER myirteam

ENTRYPOINT ["python", "-B", "core-mcp/server.py"]
