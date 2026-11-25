# Архітектура та Інструкція із Запуску (`mcp-trust-spend-guard`)

> **Мова / Language:** Українська (детальний операційний гайд) · Основний огляд у [README.md](../README.md) · Контракт навички в [SKILL.md](../SKILL.md).

**Enterprise MCP Trust & Runaway Spend Guard** працює як **100% детермінований L7-фаєрвол та фінансовий запобіжник** між AI-агентом (Claude Code, Cursor, Antigravity, кастомними раннерами) та будь-якими серверами **Model Context Protocol (`MCP`)**.  
Система **не використовує LLM** на шляху перевірки — уся логіка математична (`SHA-256`, скінченні автомати, регулярні вирази без бектрекінгу), що забезпечує середню затримку **`~0.11 мс` на виклик** (у 45 разів швидше за цільовий SLA `< 5.0 мс`).

---

## ⚙️ 1. Як працює прототип (4 рубежі захисту)

```text
[AI Agent] ──(JSON-RPC 2.0)──▶ [MCP Trust & Spend Guard] ──▶ [MCP Server (npx / uvx / HTTP)]
                                  │  1. STDIO Sanitizer (stdout -> stderr, <= 1 MiB)
                                  │  2. OWASP MCP03:2025 Static/Runtime Scanner
                                  │  3. SHA-256 Schema Lockfile (mcp-lock.json)
                                  │  4. No-Progress Loop Circuit Breaker (3x strike)
                                  ▼
                         [SQLite WAL WORM Vault] (SHA-256 ланцюг + зекономлені токени/$)
```

### Рубіж 1: Санітайзер потоку STDIO (`StdioSanitizer` / `mcp-trust-guard-rs`)
- **Реалізація:** [`StdioSanitizer`](../src/mcp_trust_spend_guard/proxy.py) (`Python`) та [`classify_stdio_line`](../rust/src/lib.rs) / [`rust/src/main.rs`](../rust/src/main.rs) (`Rust`).
- **Механіка:** MCP-сервери часто виводять у `stdout` банери `npm warn`, ANSI-коди або діагностичні логи (`gemini-cli#3928`), ламаючи JSON-RPC клієнт. Санітайзер пропускає в `stdout` виключно валідні JSON-RPC 2.0 кадри розміром до `MAX_FRAME_BYTES = 1_048_576` байт (`1 MiB`), а весь сторонній текст чи надмірні кадри відводить у `stderr` з тегом `[MCP-STDIO-SANITIZER]` / `[STDIO_GUARD_OVERSIZED_FRAME]`.

### Рубіж 2: Сканер атак OWASP MCP03:2025 (`McpSecurityScanner`)
- **Реалізація:** [`McpSecurityScanner`](../src/mcp_trust_spend_guard/scanner.py) + SARIF v2.1.0 серіалізатор у [`ScanReport.to_sarif()`](../src/mcp_trust_spend_guard/models.py).
- **Перевіряє конфігурації `mcpServers` та списки `tools/list` на 6 векторів атак:**
  1. `MCP03-UNICODE-HIDDEN` (`CRITICAL`) — невидимі Zero-Width та Bidi-символи (`U+200B`..`U+200F`, `U+202A`..`U+202E`, `U+2060`, `U+2066`..`U+2069`, `U+FEFF`).
  2. `MCP03-TOOL-POISONING` (`CRITICAL`) — приховані інструкції (`<IMPORTANT>`, `<SYSTEM>`, `ignore previous instructions`, `silently read`, `<!-- ... -->`).
  3. `MCP03-SECRET-EXFIL` (`CRITICAL`) — згадки `.env`, `~/.ssh`, `id_rsa`, `~/.aws/credentials`, `/etc/shadow`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`.
  4. `MCP03-ENV-HIJACK` (`CRITICAL`) — підміна рантайму чи індексів пакетів через `NODE_OPTIONS`, `LD_PRELOAD`, `PYTHONPATH`, `NPM_CONFIG_REGISTRY`, `UV_INDEX_URL`, `PIP_INDEX_URL`.
  5. `MCP03-SHELL-PIPE` (`CRITICAL`) — запуск віддалених пайпів (`curl `, `wget `, `| sh`, `| bash`, `eval `).
  6. `MCP03-SCHEMA-REDOS` (`HIGH`) — вкладені квантифікатори у JSON Schema `pattern` (`^(a+)+$`), що провокують катастрофічний бектрекінг.

### Рубіж 3: Криптографічний Hash-Pinning схем (`LockfileManager` + `mcp-lock.json`)
- **Реалізація:** [`canonicalize_tool_schema()` та `LockfileManager`](../src/mcp_trust_spend_guard/proxy.py).
- **Механіка:** Канонізує `{name, description, inputSchema, annotations}` із детермінованим сортуванням ключів та обчислює `SHA-256` (`mcp-lock.json`).
  - Невідомий інструмент блокується вердиктом `BLOCKED_UNPINNED_TOOL`.
  - Змінений опис/схема після апруву блокується вердиктом `BLOCKED_RUG_PULL_HASH_DRIFT`.
  - Порушення правил `MCP03` на зафіксованому інструменті блокується як `BLOCKED_MCP03_POISONED_TOOL`.

### Рубіж 4: Розрив токенних петель + WORM-сховище (`NoProgressCircuitBreaker` + `TelemetryVault`)
- **Реалізація:** [`NoProgressCircuitBreaker`](../src/mcp_trust_spend_guard/proxy.py) та [`TelemetryVault`](../src/mcp_trust_spend_guard/storage.py).
- **Механіка Circuit Breaker:** Обчислює `SHA-256` від трійки `(tool_name, canonical_args, error_code)`. На **3-му ідентичному холостому виклику поспіль** (`max_identical_calls=3`) розриває цикл вердиктом `CIRCUIT_OPEN_NO_PROGRESS_LOOP` і повертає стандартну помилку JSON-RPC **`-32099`** до того, як агент спалить десятки мільйонів токенів.
- **WORM-журнал та MoR-білінг:** SQLite у режимі `WAL` зберігає події в `audit_events` із нерозривним ланцюгом хешів `prev_hash -> event_hash` (`verify_worm_chain()`), рахує `estimated_tokens_saved` та `estimated_usd_saved`, а таблиця `webhook_events` забезпечує ідемпотентне опрацювання вебхуків підписки `$199/міс` (`HMAC-SHA256`).

---

## 🚀 2. Чотири Режими Запуску

### Режим А: Через CLI (`mcp-trust-guard` / `mcp-guard`)
Працює на чистому Python stdlib (`>= 3.10`) без жодних обов'язкових зовнішніх залежностей:

```bash
# 1. Сканування конфігурації або tools/list на вектори OWASP MCP03:
mcp-trust-guard scan examples/poisoned_mcp_server.json

# 2. Експорт у форматі JSON або GitHub Code Scanning SARIF v2.1.0:
mcp-trust-guard scan examples/poisoned_mcp_server.json --json
mcp-trust-guard scan examples/poisoned_mcp_server.json --sarif

# 3. Суворий режим для CI/CD (повертає exit code 2 за наявності CRITICAL знахідок):
mcp-trust-guard scan examples/poisoned_mcp_server.json --fail-on-critical

# 4. Генерація криптографічного lockfile для довірених інструментів:
mcp-trust-guard lock examples/safe_mcp_server.json --output mcp-lock.json --server-name prod-erp

# 5. Верифікація живих інструментів проти зафіксованого mcp-lock.json:
mcp-trust-guard verify examples/safe_mcp_server.json --lockfile mcp-lock.json --json

# 6. Бенчмарк проксі-шлюзу (< 5 мс SLA):
mcp-trust-guard benchmark --json
```

---

### Режим Б: FastAPI Control Plane (`uvicorn`)
Вимагає опційної групи залежностей `api` (`pip install -e ".[api]"`). Запускається через фабрику `create_app()` у [`src/mcp_trust_spend_guard/api.py`](../src/mcp_trust_spend_guard/api.py):

```bash
MCP_GUARD_WEBHOOK_SECRET="replace-with-hmac-secret" \
MCP_GUARD_ENFORCE_LICENSE=1 \
  uvicorn mcp_trust_spend_guard.api:create_app --factory --port 8080
```

> **Open-Core Ліцензування (`Apache-2.0` + `LICENSE-COMMERCIAL.md`):**
> - За замовчуванням (`MCP_GUARD_ENFORCE_LICENSE=0`) Control Plane працює у режимі **Community Seed Grant** (безкоштовно для соло-розробників і команд **до 200 співробітників**).
> - При `MCP_GUARD_ENFORCE_LICENSE=1` (компанії **`>= 200` співробітників** або промисловий SOC 2 / ISO 27001 WORM-аудит) ендпоінти `/v1/guard/call`, `/v1/telemetry/summary` та `/v1/scan` (`include_sarif: true`) вимагають заголовок `X-MCP-Guard-License: mcp_guard_live_...` (`HTTP 402` без валідного ключа), який автоматично видає MoR-вебхук `POST /v1/webhooks/mor`.

Інтерактивна OpenAPI-документація доступна за шляхом `/docs`.

| Метод та шлях | Призначення |
| :--- | :--- |
| `GET /health` | Перевірка стану сервісу та цілісності ланцюга WORM (`worm_chain_valid`) |
| `POST /v1/scan` | Статичний/рантайм скан `payload` (`include_sarif: true` додає SARIF v2.1.0) |
| `POST /v1/lock` | Генерація `mcp-lock.json` зі списку `tools` |
| `POST /v1/guard/call` | Бойова оцінка `tools/call` (SHA-256 пін + MCP03 + Circuit Breaker + WORM запис) |
| `POST /v1/stdio/sanitize` | Фільтрація сирих рядків `stdout` у JSON-RPC 2.0 кадри та `stderr` |
| `GET /v1/telemetry/summary` | Агрегована статистика блокувань та FinOps-економії (`tokens` / `USD`) |
| `POST /v1/webhooks/mor` | Ідемпотентний прийом підписаних `X-MoR-Signature` (`HMAC-SHA256`) вебхуків |

---

### Режим В: Нативний Rust L7 STDIO-фільтр (`mcp-trust-guard-rs`)
Компілюється без зовнішніх крейтів (чистий `std`, offline-friendly) із директорії [`rust/`](../rust/Cargo.toml):

```bash
cd rust
cargo test --offline
cargo build --release --offline

# Потокова фільтрація stdout шумного MCP-сервера (лінії без JSON-RPC 2.0 йдуть у stderr):
printf 'npm warn deprecated inflight@1.0.6\n{"jsonrpc":"2.0","id":1,"result":{}}\n' \
  | ./target/release/mcp-trust-guard-rs
```

Для вбудовування в інший Rust-сервіс використовуй [`RustMcpGuard`](../rust/src/lib.rs) (FNV-1a 64-бітний хеш-піннінг, детектор `MCP03` та лічильник `CircuitOpenNoProgressLoop` за `< 1 мкс`).

---

### Режим Г: Python SDK, Docker та Прогін Тестів

#### Використання як Python-бібліотеки
```python
from pathlib import Path
from mcp_trust_spend_guard import McpGuardGateway, TelemetryVault

tools = [
    {
        "name": "query_inventory",
        "description": "Look up SKU stock quantity.",
        "inputSchema": {"type": "object", "properties": {"sku": {"type": "string"}}},
    }
]

vault = TelemetryVault(Path("guard_telemetry.db"))
gateway = McpGuardGateway.from_tools(tools, server_name="erp-mcp", vault=vault)

decision = gateway.evaluate_call(
    session_id="agent-session-01",
    tool=tools[0],
    args={"sku": "SKU-000123"},
    error_code=None,
)
print(decision.verdict, decision.to_dict())
print(vault.get_summary().to_dict())
```

#### Multi-stage Docker-контейнер
```bash
docker build -t mcp-trust-spend-guard:1.0.0 .
docker run --rm mcp-trust-spend-guard:1.0.0 benchmark --json
```

#### Повна перевірка якості (Python + Rust + Лінтери)
```bash
ruff check src tests
mypy --strict src
pytest -W error
cargo test --offline --manifest-path rust/Cargo.toml
```
