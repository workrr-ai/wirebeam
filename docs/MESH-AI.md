# Wirebeam AI

**Wirebeam AI** gives every approved device on your Wirebeam mesh zero-key, OpenAI-compatible AI at `http://ai.<network>.wirebeam.io/v1`—served locally by `wirebeam-daemon`, resolved privately via **BeamDNS** (never public DNS), authenticated by device identity, budgeted per tag with **per-model RPM limits**, and billed strictly pay-per-use on prepaid credits (or directly on your own Cloudflare account via BYOC).

> **Opt-in & off by default.** Wirebeam AI is disabled on every network until an owner or admin explicitly enables it in **Dashboard → Wirebeam AI** (in the **Networking & AI** section of the sidebar).

---

## Availability & Pricing

| Edition | Cost | Billing Model |
| :--- | :--- | :--- |
| **Hosted Relay Pro ($20/mo) & Fleet Ops ($99/mo) — Wirebeam Credits** | **0% token markup + 5% processing fee** | Prepaid USD Credit Wallet (`+$10`, `+$25`, `+$100`). Exact published Cloudflare rates are deducted per call; checkout adds a transparent **5%** Stripe & gateway processing fee. Hard-stopped at `$0.00` (`402 Payment Required`). |
| **Hosted Relay Pro ($20/mo) & Fleet Ops ($99/mo) — Your Cloudflare Account (BYOC)** | **$0 Wirebeam AI fee** | Connect your **Cloudflare Account ID** and scoped **API Token** once in **Dashboard → Settings → Cloudflare Account** (linked from **Wirebeam AI**; also powers 1-click custom tunnel domains; optional custom Gateway ID overrides Cloudflare's `default` gateway for Frontier models). Usage bills directly to your Cloudflare account while keeping zero-key device auth, Tag AI Policies, per-model RPM limits, and Reports. |
| **Hosted Free / Self-Hosted (MIT)** | — | Exclusive to **Wirebeam Cloud Pro & Fleet Ops**. |

Switch between **Wirebeam Credits** and **Your Cloudflare** at any time in **Dashboard → Wirebeam AI → AI Billing Mode** with zero config changes on connected devices.

---

## How It Works

1. An admin enables **Wirebeam AI** in **Dashboard → Wirebeam AI** (accepting the Wirebeam AI Addendum on Hosted Cloud) and adds prepaid credits (if hosted).
2. The control plane pushes `mesh_ai_enabled: true` over WebSocket to approved devices.
3. On each approved device, `wirebeam-daemon` starts a **local-only** HTTP proxy (`client/crates/wirebeam-daemon/src/ai_proxy.rs`) on `<self_mesh_ip>:80` (or `127.0.0.1:41822` in dry-run mode) and resolves `ai.<network>.wirebeam.io` locally via BeamDNS.
4. Any local process calls `http://ai.<network>.wirebeam.io/v1/...` using any OpenAI-compatible SDK. `wirebeam-daemon` strips caller `Authorization` and `Host` headers, attaches the node's Wirebeam **device JWT**, and forwards the request to `{control_url}/v1/mesh-ai/v1/...`.
5. The control plane verifies the device JWT, resolves the node's tags, enforces the **default-deny Tag AI Policy** (allowed models, daily/monthly USD caps, **per-model RPM limits**), reserves estimated cost atomically, runs inference via **Cloudflare Workers AI** or **Cloudflare AI Gateway Unified Billing** (for Frontier models), and settles the actual cost after the response completes.

---

## OpenAI-Compatible Endpoints

All endpoints are served locally at `http://ai.<network>.wirebeam.io/v1` (forwarded to `/v1/mesh-ai/v1/*` on the control plane):

| Method & Path | Description |
| :--- | :--- |
| `GET /v1/models` | Lists models permitted for this device based on its active Tag AI Policies, including provider, aliases, and microcent pricing. |
| `POST /v1/chat/completions` | Chat completions with streaming SSE (`stream: true`), non-streaming JSON, tool calls (`tools` / `tool_choice`), `response_format`, and `reasoning_effort` (defaults to `"low"` for reasoning models). |
| `POST /v1/embeddings` | Generates vector embeddings from a string or array of strings (`input`). |
| `POST /v1/audio/transcriptions` | Speech-to-text transcription via `multipart/form-data` (`file` field, up to **25 MB**). |

---

## Drop-In SDK & `curl` Examples

No API key is required on disk—`apiKey` is ignored by the local daemon proxy and replaced with the device's authenticated JWT.

### JavaScript / TypeScript (`openai`)

```ts
import OpenAI from "openai";

const ai = new OpenAI({
  baseURL: "http://ai.acme.wirebeam.io/v1",
  apiKey: "wirebeam", // ignored; device identity authenticates
});

const resp = await ai.chat.completions.create({
  model: "wb/claude",
  messages: [{ role: "user", content: "Triage this outage log." }],
}, {
  headers: {
    "X-Wirebeam-Workload": "ops-triage",
    "X-Wirebeam-Fallback-Model": "wb/fast",
  },
});

console.log(resp.choices[0].message.content);
```

### Python (`openai`)

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://ai.acme.wirebeam.io/v1",
    api_key="wirebeam",  # ignored; device identity authenticates
)

stream = client.chat.completions.create(
    model="wb/chat",
    messages=[{"role": "user", "content": "Draft a systemd unit checklist."}],
    stream=True,
)
for chunk in stream:
    delta = chunk.choices[0].delta.content
    if delta:
        print(delta, end="", flush=True)
```

### `curl`

```sh
# List models allowed for this device
curl -s http://ai.acme.wirebeam.io/v1/models | jq .

# Chat completion with workload tag and fallback model
curl -s http://ai.acme.wirebeam.io/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "X-Wirebeam-Workload: log-triage" \
  -H "X-Wirebeam-Fallback-Model: wb/fast" \
  -d '{"model":"wb/reason","messages":[{"role":"user","content":"Hello"}]}'

# Embeddings
curl -s http://ai.acme.wirebeam.io/v1/embeddings \
  -H "Content-Type: application/json" \
  -d '{"model":"wb/embed","input":"Wirebeam mesh VPN"}'

# Audio transcription (STT)
curl -s http://ai.acme.wirebeam.io/v1/audio/transcriptions \
  -F "model=wb/stt" \
  -F "file=@sample.wav"
```

---

## Model Catalog (65 Models Across 16 Providers)

Wirebeam AI ships with **65 curated models** (50 chat, 9 embeddings, 6 audio STT) across **16 providers**, metered in integer **microcents** (`$1.00 = 100,000,000 microcents`; `1 cent = 1,000,000 microcents`). Call `GET /v1/models` on any device to inspect the full live catalog permitted for its tags.

### Providers Included

- **Frontier Models (via Cloudflare AI Gateway Unified Billing):**
  - **Anthropic:** Claude Opus 5.6, Claude Sonnet 5.6, Claude Haiku 5.5, Claude Opus 4.6, Claude Sonnet 4.6, Claude Haiku 4.5
  - **OpenAI:** GPT-6.3 Astra, GPT-6.2 Sol, GPT-6 Luna, GPT-5.4, GPT-5.2, GPT-4o, Embedding 3 Small/Large
  - **Google:** Gemini 3.1 Pro, Gemini 3.8 Flash, Gemini 2.5 Pro / Flash / Flash Lite
  - **xAI:** Grok 4.7, Grok 4.6, Grok 4.20
- **Open-Weight & Cloudflare Workers AI Models:**
  - **OpenAI (OSS):** GPT-OSS 120B, GPT-OSS 20B
  - **Meta:** Llama 3.3 70B Fast, Llama 4 Scout 17B, Llama 3.1 8B Fast
  - **DeepSeek:** DeepSeek V4 Pro, DeepSeek V4 Flash, R1 Distill Qwen 32B
  - **Moonshot:** Kimi K2.7 Code, Kimi K2.6, Kimi K2.5
  - **Z.ai:** GLM 5.3, GLM 5.3 Flash, GLM 5.2, GLM 4.7 Flash
  - **Plus:** Qwen, NVIDIA, Mistral, IBM, AI Singapore, BAAI, PFN, Deepgram (`Nova 3` STT), and Whisper (`Large v3 Turbo` STT)

### Short Aliases (`wb/*`)

You can pass either a full model ID or any of these **18 short aliases** *(across 17 rows; `wb/reason` and `wb/extract` share `@cf/openai/gpt-oss-120b`)*:

| Alias | Model ID | Kind | Input / 1M | Output / 1M |
| :--- | :--- | :--- | :--- | :--- |
| `wb/claude-opus` | `anthropic/claude-opus-5-6` | Chat | $4.00 | $20.00 |
| `wb/claude` | `anthropic/claude-sonnet-5-6` | Chat | $2.00 | $10.00 |
| `wb/claude-fast` | `anthropic/claude-haiku-5-5` | Chat | $0.10 | $0.50 |
| `wb/gpt` | `openai/gpt-6.2-sol` | Chat | $2.00 | $10.00 |
| `wb/gpt-fast` | `openai/gpt-6-luna` | Chat | $0.10 | $0.50 |
| `wb/gemini` | `google-ai-studio/gemini-3.1-pro` | Chat | $2.00 | $12.00 |
| `wb/gemini-fast` | `google-ai-studio/gemini-3.8-flash` | Chat | $0.75 | $3.75 |
| `wb/grok` | `xai/grok-4.7` | Chat | $2.00 | $6.00 |
| `wb/reason`, `wb/extract` | `@cf/openai/gpt-oss-120b` | Chat | $0.35 | $0.75 |
| `wb/fast-reason` | `@cf/openai/gpt-oss-20b` | Chat | $0.20 | $0.35 |
| `wb/chat` | `@cf/meta/llama-3.3-70b-instruct-fp8-fast` | Chat | $0.30 | $2.25 |
| `wb/scout` | `@cf/meta/llama-4-scout-17b-16e-instruct` | Chat | $0.27 | $0.85 |
| `wb/fast` | `@cf/meta/llama-3.1-8b-instruct-fast` | Chat | $0.05 | $0.40 |
| `wb/deepseek` | `@cf/deepseek-ai/deepseek-v4-pro-0813` | Chat | $0.50 | $1.50 |
| `wb/code` | `@cf/moonshotai/kimi-k2.7-code` | Chat | $0.45 | $1.80 |
| `wb/embed` | `@cf/baai/bge-base-en-v1.5` | Embeddings | $0.07 | — |
| `wb/stt` | `@cf/deepgram/nova-3` | Audio STT | $0.006 / min | — |

*(Reasoning models default to `reasoning_effort: "low"` unless overridden in the request body.)*

---

## Optional Headers

### Request Headers

| Header | Purpose |
| :--- | :--- |
| `X-Wirebeam-Workload` | Optional workload label (sanitized to lowercase `[a-z0-9._:/-]`, max 64 chars) recorded in hourly usage rollups, **Reports → Wirebeam AI**, and the 24-hour dashboard table. |
| `X-Wirebeam-Fallback-Model` | Optional fallback chat model (must also be permitted for the device's tags) automatically retried if the primary model hits a Cloudflare capacity/rate-limit error (`3040`, `3021`, `4006`, `429`). |

### Response Headers

| Header | Purpose |
| :--- | :--- |
| `X-Wirebeam-Model` | Resolved model ID that served the request (reflects the fallback model if fallback triggered). |
| `X-Wirebeam-Cost-Microcents` | Exact settled cost in integer microcents (included on non-streaming chat responses). |

---

## Tag AI Policies, Per-Model RPM & Bulk Device Tagging

Wirebeam AI is **default-deny**: a device cannot call any model until a matching policy allows it. Configure policies in **Dashboard → Wirebeam AI → Tag AI Policies**:

- **Target Tag:** Choose `*` (all devices), an existing device tag, or create a new tag with the unified **Tag Picker** (lowercase letters, numbers, hyphens, or underscores).
- **Bulk Device Tagging:** Assign or remove the target tag across multiple devices directly inside the policy builder—saving the policy updates device tags atomically.
- **Allowed Models Filter & Picker:** Use the single filter chip row and search box (with live match count) to find and toggle any of the 65 models.
- **Daily & Monthly Spend Caps (USD):** Per-device caps reset on UTC day/month boundaries (`0` = prepaid wallet limit only).
- **Per-Model RPM Limits:** Rate limits are isolated **per device and per model**, so a burst on one model (e.g. `wb/fast`) does not throttle calls to another model (e.g. `wb/claude`).
- **24-Hour Usage Telemetry:** Track requests, errors/429s, tokens, and spend aggregated by device, tag, model, and `X-Wirebeam-Workload`.

---

## Wirebeam AI Reports

Open **Dashboard → Reports → Wirebeam AI** for monthly and historical analytics (included on Hosted Relay Pro & Fleet Ops):

- **Monthly Spend, Tokens & Latency:** Aggregated totals across your fleet for the current billing cycle.
- **Top Devices by Spend & Requests:** Identify which machines or agents drive usage.
- **Breakdown by Model & by Tag:** Compare Frontier vs. open-weight model usage and per-tag policy budgets.
- **6-Month Spend Trend Chart:** Track monthly spend over time.
- **CSV & JSON Export:** Export Wirebeam AI usage alongside connection events, relay totals, and audit logs.

---

## CLI & Environment Variables

```sh
# Check whether Wirebeam AI is enabled, approved, and active on this device
wirebeam ai status
```

| Environment Variable | Default | Purpose |
| :--- | :--- | :--- |
| `WIREBEAM_AI_ADDR` | `<self_mesh_ip>:80` (dry-run: `127.0.0.1:41822`) | Override the bind address of the local Wirebeam AI HTTP proxy. |

---

## Security & Privacy Model

- **Local-Only Proxy Enforcement:** `is_allowed_local_peer()` in `ai_proxy.rs` rejects any connection that does not originate from loopback (`127.0.0.1`, `::1`) or the host's own mesh TUN IP. Other mesh peers cannot spend this device's identity or budget.
- **Zero API Keys on Disk:** Caller `Authorization` and `Host` headers are strictly dropped before proxying; only the daemon-held device JWT is sent to the control plane.
- **Encrypted BYOC Credentials:** When using **Your Cloudflare (BYOC)** mode, your Cloudflare API token is encrypted at rest using AES-256-GCM with per-network Additional Authenticated Data (`BYOC_ENCRYPTION_KEY`) and never returned in API responses.
- **Separate from Zero-Knowledge P2P Traffic:** While WireGuard mesh tunnels remain end-to-end encrypted and zero-knowledge, prompts, text, and audio **explicitly sent** to `http://ai.<network>.wirebeam.io/v1` are processed by **Cloudflare Workers AI** and **Cloudflare AI Gateway** (never exposed to public API keys and not used to train models).
- **Hard Spend Protection:** Hosted requests atomically reserve estimated cost before inference, hard-stop at `$0.00` (`402 Payment Required`), and settle failed calls at `$0.00`. An optional `MAX_GLOBAL_AI_DAILY_MICROCENTS` circuit breaker protects hosted capacity.
