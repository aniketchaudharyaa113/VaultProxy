# VaultProxy Multi-Language Integration Guide

VaultProxy is an OpenAI-compatible HTTP reverse proxy. Any programming language, framework, or client library that can communicate with the OpenAI API can use VaultProxy with **zero modifications** to prompt engineering or schema logic.

Simply change the **`base_url`** (or `baseURL`) to `http://127.0.0.1:8000/v1` (or `http://127.0.0.1:8000`).

---

## 1. Node.js & TypeScript

### Using the Official OpenAI SDK (`openai` npm package)

```typescript
import OpenAI from "openai";

const openai = new OpenAI({
  baseURL: "http://127.0.0.1:8000/v1", // or http://127.0.0.1:8000
  apiKey: process.env.VAULT_AUTH_TOKEN || "local_dev_token",
});

async function main() {
  const completion = await openai.chat.completions.create({
    model: "gpt-4o",
    messages: [
      { role: "user", content: "Customer PAN is ABCPB1234F and mobile is 9876543210." }
    ],
    stream: true,
  });

  for await (const chunk of completion) {
    process.stdout.write(chunk.choices[0]?.delta?.content || "");
  }
}

main();
```

### Using Native `fetch` (Node.js 18+)

```javascript
const response = await fetch("http://127.0.0.1:8000/v1/chat/completions", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "Authorization": `Bearer ${process.env.VAULT_AUTH_TOKEN || ""}`,
  },
  body: JSON.stringify({
    model: "gpt-4o",
    messages: [{ role: "user", content: "My Aadhaar is 367598341203" }],
  }),
});

const data = await response.json();
console.log(data.choices[0].message.content);
```

---

## 2. Java & Spring Boot

### Option A: Spring AI

In your `application.yml` (or `application.properties`):

```yaml
spring:
  ai:
    openai:
      base-url: http://localhost:8000
      api-key: ${VAULT_AUTH_TOKEN:dummy_token}
      chat:
        options:
          model: gpt-4o
```

In your Spring Service:

```java
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.stereotype.Service;

@Service
public class AssistantService {

    private final ChatModel chatModel;

    public AssistantService(ChatModel chatModel) {
        this.chatModel = chatModel;
    }

    public String ask(String userPrompt) {
        // VaultProxy automatically masks PAN/Aadhaar/Phone before sending upstream,
        // and restores the real values in the returned reply.
        return chatModel.call(userPrompt);
    }
}
```

### Option B: LangChain4j

```java
import dev.langchain4j.model.openai.OpenAiChatModel;

OpenAiChatModel model = OpenAiChatModel.builder()
    .baseUrl("http://127.0.0.1:8000/v1")
    .apiKey(System.getenv().getOrDefault("VAULT_AUTH_TOKEN", "local_token"))
    .modelName("gpt-4o")
    .build();

String answer = model.generate("Customer PAN is ABCPB1234F");
System.out.println(answer);
```

---

## 3. Ruby

### Using `ruby-openai` Gem

```ruby
require "openai"

client = OpenAI::Client.new(
  access_token: ENV.fetch("VAULT_AUTH_TOKEN", "dummy_token"),
  uri_base: "http://127.0.0.1:8000"
)

response = client.chat(
  parameters: {
    model: "gpt-4o",
    messages: [
      { role: "user", content: "Verify account for Aadhaar 367598341203" }
    ]
  }
)

puts response.dig("choices", 0, "message", "content")
```

---

## 4. Go

### Using `github.com/sashabaranov/go-openai`

```go
package main

import (
	"context"
	"fmt"
	"os"

	openai "github.com/sashabaranov/go-openai"
)

func main() {
	config := openai.DefaultConfig(os.Getenv("VAULT_AUTH_TOKEN"))
	config.BaseURL = "http://127.0.0.1:8000/v1"

	client := openai.NewClientWithConfig(config)
	resp, err := client.CreateChatCompletion(
		context.Background(),
		openai.ChatCompletionRequest{
			Model: openai.GPT4o,
			Messages: []openai.ChatCompletionMessage{
				{
					Role:    openai.ChatMessageRoleUser,
					Content: "My PAN number is ABCPB1234F",
				},
			},
		},
	)
	if err != nil {
		panic(err)
	}

	fmt.Println(resp.Choices[0].Message.Content)
}
```

---

## 5. Python

### OpenAI Python SDK

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8000/v1",
    api_key="your_vault_auth_token",
)

response = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "My PAN is ABCPB1234F"}],
    stream=True,
)

for chunk in response:
    content = chunk.choices[0].delta.content or ""
    print(content, end="", flush=True)
```

### LangChain

```python
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(
    base_url="http://127.0.0.1:8000/v1",
    api_key="your_vault_auth_token",
    model="gpt-4o",
)

print(llm.invoke("Customer phone is 9876543210").content)
```

---

## Summary of Compatible Routes

VaultProxy handles requests with or without the `/v1` prefix:

| Endpoint | Method | Supported Client Auth Headers | Status |
| :--- | :--- | :--- | :--- |
| `/v1/chat/completions` or `/chat/completions` | POST | `Authorization: Bearer` | Supported |
| `/v1/responses` or `/responses` | POST | `Authorization: Bearer` | Supported (tested with mocks) |
| `/v1/messages` | POST | `Authorization: Bearer` or `x-api-key` | Supported (tested with mocks) |
| `/openai/deployments/{deployment}/chat/completions` | POST | `Authorization: Bearer` or `api-key` | Supported (tested with mocks) |
| `/v1/embeddings` or `/embeddings` | POST | `Authorization: Bearer` | Supported |
| `/v1/models` or `/models` | GET | `Authorization: Bearer` | Supported |
| `/healthz` | GET | None (Health probe) | Supported |
| `/readyz` | GET | `Authorization: Bearer` (optional in dev, diagnostic in prod) | Supported |

When `VAULT_AUTH_TOKEN` is configured, each route validates the client token using constant-time comparison (`hmac.compare_digest`). `x-api-key` is accepted **only** on `/v1/messages`, and `api-key` is accepted **only** on `/openai/deployments/{deployment}/chat/completions`; neither client token header is ever forwarded upstream or logged. If `Authorization` is present, it must match `Bearer <VAULT_AUTH_TOKEN>` (a conflicting wrong `Authorization` header is rejected even if `x-api-key` or `api-key` matches). Upstream credentials are attached separately from `UPSTREAM_API_KEY`.

---

## Runnable Example Clients

Start VaultProxy against `demo/mock_upstream.py` (or any OpenAI-compatible upstream), then run any of the repository examples (all use synthetic / fake data and print `X-Vault-Report`):

- **Python (`openai` SDK)**: [`examples/python_openai_sdk.py`](../examples/python_openai_sdk.py) — demonstrates `with_raw_response` header inspection and SSE streaming.
- **Node.js 18+ (`fetch`)**: [`examples/node_fetch.mjs`](../examples/node_fetch.mjs) — zero-dependency script inspecting `X-Vault-Report` and restored replies.
- **cURL (`bash`)**: [`examples/curl.sh`](../examples/curl.sh) — non-streaming (`-D -`) and streaming (`--no-buffer`) requests.

You can also print a ready-to-run snippet directly from the CLI:

```bash
vaultproxy run --print-sdk-snippet python
vaultproxy run --print-sdk-snippet node
vaultproxy run --print-sdk-snippet curl
```

---

## Native Provider API Status (Honest Status)

VaultProxy provides pass-through routes for OpenAI Chat Completions, OpenAI Responses, Anthropic Messages, and Azure OpenAI deployment chat completions. It does **not** translate between vendor schemas — your client speaks the target provider's schema to VaultProxy, and VaultProxy masks/restores in place before forwarding upstream:

| Provider API | Route & Upstream Behavior | Verification Status |
| :--- | :--- | :--- |
| **OpenAI Responses** | `/v1/responses` (or `/responses`) with instruction injection into `instructions` and SSE/JSON restore. Client authenticates with `Authorization: Bearer <VAULT_AUTH_TOKEN>`. | Tested with mocked upstreams, not live OpenAI API. |
| **Anthropic native (`/v1/messages`)** | `/v1/messages` with instruction injection into top-level `system`, client-supplied `thinking` fail-closed inspection, untouched upstream `thinking` blocks, and SSE/JSON restore. Client authenticates with `Authorization: Bearer` or `x-api-key`; upstream receives `UPSTREAM_API_KEY` as `x-api-key`. | Tested with mocked upstreams, not live Anthropic API. |
| **Azure OpenAI** | `/openai/deployments/{deployment}/chat/completions` preserving query params (such as `api-version`). Client authenticates with `Authorization: Bearer` or `api-key`; upstream receives `UPSTREAM_API_KEY` as `api-key`. | Tested with mocked upstreams, not live Azure OpenAI API. |

To verify against a live vendor key on your own machine, run `scripts/real_model_check.py` (see the script docstring for env vars). If you need schema translation between vendors (for example calling an Anthropic endpoint from an OpenAI SDK), place a translation gateway such as LiteLLM behind VaultProxy.

---

## OS, Python, and Optional Feature Compatibility Matrix

| Feature / Extra | Linux | macOS | Windows | Python Versions | Notes / Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Core text proxy (`pip install vaultproxy`) | Supported | Supported (CI job added; not run locally) | Supported (CI job added; not run locally) | 3.11, 3.12, 3.13+ | Text rules, JSON/code/contextual detection, CLI, streaming restore. Locally verified on Linux Python 3.12. |
| `[vision]` (`pillow`, `rapidocr-onnxruntime`, `pyzbar`, `pytesseract`) | Supported | Untested | Untested | 3.11, 3.12 only | `rapidocr-onnxruntime` declares `<3.13`. `rapidocr` 3.10.1 supports `>=3.8,<4` on PyPI, but API migration and accuracy are not yet tested. `zbar`/`tesseract` are optional OS binaries. |
| `[pdf]` (`pypdf`, `pypdfium2`) | Supported | Untested | Untested | 3.11, 3.12+ | Text-layer PDF extraction and scanned page rendering. |
| `[presidio]` (`presidio-analyzer`) | Optional | Optional | Optional | 3.11, 3.12+ | Not installed or benchmarked in this workspace; strict mode fails closed (HTTP 503) if enabled and unavailable. |
| `[gliner]` (`gliner`) | Optional | Optional | Optional | 3.11, 3.12+ | Not installed or benchmarked in this workspace; strict mode fails closed (HTTP 503) if enabled and unavailable. |
| Local SLM (`GEMMA_BACKEND=ollama`) | Supported | Supported | Supported | 3.11+ | Requires user-installed Ollama server (`GEMMA_MODEL=gemma4:e2b` default). Tested with mocked HTTP responses locally. |
| Docker (`runner-slim` / `runner-vision`) | Supported | Docker Desktop | Docker Desktop / WSL2 | 3.12 (image) | `runner-slim` omits OCR/OpenCV/ZBar/Tesseract. Not built locally if Docker daemon is unavailable. |

---

## Installation by Operating System

### Linux (Debian / Ubuntu)

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install vaultproxy

# Optional: vision + OCR system libraries and extras (Python 3.11-3.12)
sudo apt-get update && sudo apt-get install -y libzbar0 libgl1 fonts-dejavu-core tesseract-ocr
pip install "vaultproxy[vision,pdf]"
```

### macOS (Homebrew)

```bash
brew install python@3.12
python3.12 -m venv .venv
source .venv/bin/activate
pip install vaultproxy

# Optional: vision + OCR system libraries and extras (Python 3.11-3.12)
brew install zbar tesseract
pip install "vaultproxy[vision,pdf]"
```

### Windows (PowerShell)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install vaultproxy

# Optional: PDF support (vision/OCR requires Python 3.11-3.12 and native zbar/tesseract binaries)
pip install "vaultproxy[pdf]"
```

Note: core text-only installation (`pip install vaultproxy`) works on Python 3.11, 3.12, and 3.13+ without vision or OCR packages. Vision/OCR development dependencies live in the separate `[dev-vision]` extra.
