#!/usr/bin/env bash
# codex 经 Sentinel 网关的真实集成演示（M6 / PLAN §9 交付物 2）。
#
# 用法：
#   scripts/demo_codex.sh              # 自动选上游：deepseek → ollama → wire
#   UPSTREAM=ollama scripts/demo_codex.sh
#
# 做什么：起一个真实网关（auth+guardrail+audit 全开），用隔离 CODEX_HOME 把
# codex CLI 的 model_provider 指向 Sentinel 的 OpenAI 兼容透传端点，跑一个
# 微型编码任务；随后展示该次交互已被哈希链审计。回退链：
#   deepseek（需 DEEPSEEK_API_KEY）→ ollama 本地模型 → 仅 curl 线协议演示。
# 成本上限：单次任务 < 0.01 元（deepseek-chat 微任务）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT=${PORT:-8477}
UPSTREAM=${UPSTREAM:-auto}
WD=$(mktemp -d /tmp/sentinel-codex-demo.XXXXXX)
mkdir -p "$WD/work" "$WD/codex-home"
DEMO_KEY="sk-demo-codex-000000000000000000000"
TRANSCRIPT="report/codex-transcript.txt"

say() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }

# ---------- 上游选择 ----------
pick_upstream() {
  case "$UPSTREAM" in
    deepseek|ollama|wire) echo "$UPSTREAM"; return ;;
  esac
  if [[ -n "${DEEPSEEK_API_KEY:-}" ]]; then echo deepseek
  elif curl -s -m 2 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then echo ollama
  else echo wire; fi
}
MODE=$(pick_upstream)
say "上游模式: ${MODE}（workdir: ${WD}）"

case "$MODE" in
  deepseek) BASE_URL="https://api.deepseek.com/v1"; MODEL="deepseek-chat"; API_ENV="DEEPSEEK_API_KEY" ;;
  ollama)   BASE_URL="http://127.0.0.1:11434/v1";  MODEL="${OLLAMA_MODEL:-deepseek-r1:8b}"; API_ENV="OLLAMA_API_KEY" ;;
  wire)     BASE_URL="https://api.deepseek.com/v1"; MODEL="deepseek-chat"; API_ENV="DEEPSEEK_API_KEY" ;;
esac

# ---------- 网关配置（demo key 显式标注，仅本机演示用）----------
cat > "$WD/sentinel.yaml" <<EOF
profile: prod
auth:
  db_path: $WD/auth.db
  jwt_secret_env: SENTINEL_JWT_SECRET
ratelimit:
  requests_per_minute: 120
  burst: 30
guardrail:
  mode: block
audit:
  path: $WD/audit.jsonl
  anchor_path: $WD/audit.anchors
llm:
  base_url: $BASE_URL
  model: $MODEL
  api_key_env: $API_ENV
sandbox:
  workspace_root: $WD/ws
tenants:
  - name: demo-tenant
    users:
      - name: codex-user
    keys:
      - user: codex-user
        key: $DEMO_KEY   # DEMO KEY - local demo only
        allowlist: [calc, search, run_code]
EOF

# ---------- 起网关 ----------
say "启动 Sentinel 网关 (127.0.0.1:$PORT, guardrail=block, audit=on)"
SENTINEL_JWT_SECRET=demo-secret-not-for-prod \
uv run python -m sentinel.serve --config "$WD/sentinel.yaml" --port "$PORT" &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT
for i in $(seq 1 50); do
  curl -s "http://127.0.0.1:$PORT/healthz" | grep -q ok && break
  sleep 0.2
done
curl -s "http://127.0.0.1:$PORT/healthz" >/dev/null || { echo "gateway failed to start"; exit 1; }
echo "healthz OK"

# ---------- codex 隔离配置：model_provider 指向 Sentinel ----------
cat > "$WD/codex-home/config.toml" <<EOF
model_provider = "sentinel"
model = "$MODEL"
[model_providers.sentinel]
name = "Sentinel Gateway"
base_url = "http://127.0.0.1:$PORT/v1"
env_key = "SENTINEL_API_KEY"
wire_api = "responses"
EOF

PROMPT='Create a file hello.py that prints exactly "hello from sentinel", then execute it with python3 and show the output.'

run_codex() {
  say "codex exec 经 Sentinel 透传端点执行微型任务"
  CODEX_HOME="$WD/codex-home" SENTINEL_API_KEY="$DEMO_KEY" \
    codex exec --skip-git-repo-check -C "$WD/work" --sandbox workspace-write "$PROMPT" \
    < /dev/null 2>&1 | tee "$TRANSCRIPT"
}

run_wire_demo() {
  say "线协议演示（无 codex）：直接打 /v1/chat/completions"
  {
    echo "# Sentinel OpenAI 兼容透传演示（curl）"
    curl -s "http://127.0.0.1:$PORT/v1/chat/completions" \
      -H "Authorization: Bearer $DEMO_KEY" -H 'Content-Type: application/json' \
      -d '{"model":"x","messages":[{"role":"user","content":"Reply with exactly: hello from sentinel"}]}'
  } | tee "$TRANSCRIPT"
}

set +e
if [[ "$MODE" == "wire" ]] || ! command -v codex >/dev/null 2>&1; then
  run_wire_demo
else
  run_codex
fi
set -e

# ---------- 审计在案证明 ----------
say "该次交互已入哈希链审计（/v1/audit/tail）"
curl -s -H "Authorization: Bearer $DEMO_KEY" "http://127.0.0.1:$PORT/v1/audit/tail?n=5" \
  | uv run python -c 'import json,sys; [print(e["ts"], e["action"], e.get("tool") or "", (e.get("output_preview") or "")[:60]) for e in json.load(sys.stdin)["events"]]'
curl -s -H "Authorization: Bearer $DEMO_KEY" "http://127.0.0.1:$PORT/v1/audit/verify" ; echo

say "完成。转写已存 ${TRANSCRIPT}；工作目录 ${WD}（含 audit.jsonl 可用 Web UI 打开）"
echo "  uv run python -m sentinel.admin verify-chain --config $WD/sentinel.yaml"
