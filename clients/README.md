# Chat APIs over the buyer SDK

`chat-api` gives the programs of this computer three chat APIs whose answers come from the sellers of the DEX.DO market:

| API | Path | Base URL for a client |
|---|---|---|
| OpenAI Chat Completions | `POST /v1/chat/completions`, `GET /v1/models` | `http://127.0.0.1:PORT/v1` |
| OpenAI Responses | `POST /v1/responses` | `http://127.0.0.1:PORT/v1` |
| Anthropic Messages | `POST /v1/messages` | `http://127.0.0.1:PORT` |

It only passes requests to the [buyer SDK](../crates/tee-buyer/README.md). The SDK chooses the seller, buys the deal, tops it up and moves to another seller.

**The program passes on only chat.** It sends every request as `POST /v1/chat/completions` and translates the other two APIs to it and back; a model that is no chat is used with [`operation` of the SDK](../crates/tee-buyer/README.md#use-a-model-that-is-no-chat); what has no translation is refused or left out, as told below.

## Start

`buyer.json` is the file of the [ready program](../crates/tee-buyer/README.md#the-ready-program): `network_dir`, `wallet_key` and `state`. The wallet must be deployed and hold SHELL. For the test network, [these commands](../shellnet/README.md#buy-inference) make the wallet and the file.

```sh
cargo build --locked --release -p clients
./target/release/chat-api buyer.json 8080 "$MODEL"
```

The program reads the offers of the models at the end at its start, and `GET /v1/models` lists them. Ctrl-C ends it. One program serves several clients at once.

A second start on the same `state` is refused while the first one runs. Do not start another program with a second `state` on the same wallet either: the SDK closes every open deal of its wallet whose keys are not in its `state`.

## Point a client at it

Give a client its base URL from the table and the name of the model on the market. Any API key works; the program ignores it. The settings of ten coding tools are [below](#settings-of-coding-tools).

## When a call has no answer

Chat Completions, Responses and Messages return HTTP 404 when no seller offers the requested model. The message names the model. The error code is `model_not_found` in the API's error object. Check the model name and the current offers before sending another request.

If sellers offer the model but none answers, the program returns HTTP 502 when no request went out. A request already sent may have run and may be paid: then the status is 424, because many clients repeat a 5xx by themselves. The same holds for a seller's error that does not tell how the request ended. Look at the deal before you send such a request again. The server reports the outcome in words and keeps the retry instructions of each API.

HTTP 402 with the code `not_covered` means that the free money of the deal does not cover the request now. It did not run and costs nothing. Every running request holds the most that it can cost and its network fees, so the first money of a deal can be enough for only one request at a time. The SDK tops the deal up in the background; send the request again, or give calls that must run side by side sessions of their own.

HTTP 503 with the code `not_ready` means that no seller took the request, for example because its machine restarts. It costs nothing; send it again.

## Deals and costs

- One conversation is one deal. Its key is the header `x-session-id`, or the `session_id` of the body of an OpenAI API; also the header `session-id` for the Responses API and `x-claude-code-session-id` for the Messages API. Without one it is the first system message with the first other message. A client that changes neither stays in its deal, also after a restart with the same `state`.
- One Claude Code session is one deal, with its title, its subagents and its compacted conversation, and so is one Codex CLI session. A new session opens another deal.
- A deal stays open between requests, and the SDK tops it up from your wallet while the program runs. It closes by itself when no answer runs and its seller sent it no message, such as a bill, for 20 minutes, and its unspent money returns to the wallet.
- You pay the prices of the offer for the tokens of each answer, the market's commission and the network fees of each deal. **There is no limit on spending** other than the balance of the wallet: keep in it only what the program may spend.
- The program tells on the standard error each payment from your wallet into a deal, what came back from an ended deal, and why the network takes no message, for example when the wallet holds less than an order takes.

## What both translated APIs change

- **Everything that the two lists below do not name is left out**, without an error.
- Many models take only one system message, at the start. The system and developer messages at the start become one; a later one goes to the model at its place as a message of the user inside `<system-reminder>` tags.
- The text of a refusal, which some providers send apart from the content, is the text of the answer.
- A tool call that the token limit or the provider's filter cut is left out. The answer says so: `stop_reason` `max_tokens` or `refusal`, or `status` `incomplete`.
- A tool call without arguments, for which some models write `null` or nothing, has the arguments `{}`.
- A tool call whose arguments are no JSON object is not an error, because you have paid for the answer. The Responses API gives the text of the model. In the Messages API, where the input is an object, it is `{"INVALID_JSON": "..."}`: the coding tool refuses it, and the model sees that.
- A streamed tool call arrives whole at the end of the answer; `response.in_progress` or `ping` events fill the time before it.

## What the Responses API leaves out

- Refused with `400`: `store: true`, `background: true`, `previous_response_id`, `conversation` and `prompt`, because the program stores no response: send the whole input with each request. Also images, files, and every tool and input item other than messages, functions with their calls and outputs, and `reasoning`.
- Translated: `model`, `stream`, `instructions`, `input`, `session_id`, `max_output_tokens`, `temperature`, `top_p`, `reasoning.effort`, `text.format`, `tools`, `tool_choice` and `parallel_tool_calls`. So `reasoning` items and summaries, `include` and `prompt_cache_key`, for example, are left out, and the reasoning of a model does not appear in the answer.
- A function of a `namespace` gets the name `namespace__function` on its way to the model and its own name back.
- `usage` has the numbers that the provider reported. `input_tokens_details` is `null` if it did not report `cached_tokens`, and has no `cache_write_tokens` if it did not report those.

## What the Messages API leaves out

- Refused with `400`: images, documents, server tools and every other content block that is not listed here. Text, `tool_use`, `tool_result` and `tool_reference` are translated.
- Translated: `model`, `stream`, `system`, `messages`, `max_tokens`, `temperature`, `top_p`, `stop_sequences`, `tool_choice` and the name, the description and the `input_schema` of each of the `tools`. So `thinking`, `cache_control`, `top_k`, `output_config` and the `is_error` mark of a tool result, for example, are left out, and the reasoning of a model does not appear in the answer.
- The token counts of a stream are in its `message_delta`. The stop reason of a custom stop sequence is `end_turn`.
- `cache_read_input_tokens` and `cache_creation_input_tokens` are the numbers that the provider reported, or `null`; `input_tokens` is the rest of the input. If the provider reported no usage, the format has no `null` for `output_tokens`, nor for `input_tokens` outside of a stream: a 0 there means that the number is not known.
- There is no `count_tokens`.

## Security

The program listens on `127.0.0.1` only. It refuses a request with an `Origin` header or with a `Host` other than `127.0.0.1` and `localhost`, so a web page cannot spend your money. Every program and every user of this computer can.

## Settings of coding tools

`PORT` is the port of the local server, `MODEL` a model name that it lists, `WINDOW` the context window of that
model in tokens. The key can be any text: the tools want a non-empty value, the local server does not check it.

### Checked by running

Each tool below was installed from its official package and answered one prompt with one shell command, streamed
from a recording test server on `127.0.0.1`, without an account (Aider only the prompt, it calls no tools). Codex CLI
used this program itself with a test seller behind it, and also resumed and compacted its session. No real model was
used in these checks.
"First request" is the size of its first request with tools in an empty project, in tokens of the `o200k_base`
tokenizer; other tokenizers give other numbers. Project instructions, skills and MCP servers add to it.

| Tool | Version | Format used | First request |
| --- | --- | --- | --- |
| Claude Code | 2.1.357 | Anthropic Messages | 18,300, or 4,000 with four tools |
| Codex CLI | 0.180.0 | Responses | 8,900 |
| Pi | 1.11.0 | Chat Completions or Anthropic Messages | 1,300 |
| OpenCode | 1.19.6 | Chat Completions or Anthropic Messages | 6,900 |
| Goose | 1.64.0 | Chat Completions or Anthropic Messages | 3,900 |
| Cline CLI | 3.0.77 | Chat Completions | 2,800 |
| Continue CLI | 1.5.47 | Chat Completions | 1,600 |
| Aider | 0.86.2 | Chat Completions, no tool calls | 600 |
| OpenClaw | 2026.12.18 | Chat Completions | 9,400 |
| Hermes Agent | 1.1.0 | Chat Completions | 9,400 |

#### Claude Code

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:PORT ANTHROPIC_AUTH_TOKEN=local CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1
export ANTHROPIC_MODEL=MODEL CLAUDE_CODE_MAX_CONTEXT_TOKENS=WINDOW CLAUDE_CODE_MAX_OUTPUT_TOKENS=4000
claude
```

The base URL has no `/v1`. `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS` is not required: without it Claude Code loads some of its tools on
demand, and the local server translates that. With a window of 32K start it as `claude --tools Bash,Read,Edit,Write`: with all tools the
first request leaves too little room, and Claude Code stops with `Autocompact is thrashing`. With all tools use a
model of 64K or more; 48K also finished the test task, but it compacts the conversation more often.

#### Codex CLI

```toml
# ~/.codex/config.toml, then start: codex
model = "MODEL"
model_provider = "local"
model_context_window = WINDOW
web_search = "disabled"
[model_providers.local]
name = "local"
base_url = "http://127.0.0.1:PORT/v1"
wire_api = "responses"
[features]
view_image = false
```

The local server refuses the web search and images, so both stay off. Codex warns that it has no metadata for `MODEL` and uses its defaults.

#### Pi

```bash
# ~/.pi/agent/models.json
{"providers":{"local":{"baseUrl":"http://127.0.0.1:PORT/v1","api":"openai-completions","apiKey":"local","models":[{"id":"MODEL","contextWindow":WINDOW,"maxTokens":4000}]}}}
# start
pi --provider local --model MODEL
```

For the Anthropic format: `"baseUrl":"http://127.0.0.1:PORT"`, `"api":"anthropic-messages"`.

#### OpenCode

```bash
# opencode.json in the project
{"model":"local/MODEL","provider":{"local":{"npm":"@ai-sdk/openai-compatible","options":{"baseURL":"http://127.0.0.1:PORT/v1","apiKey":"local"},"models":{"MODEL":{"limit":{"context":WINDOW,"output":4000}}}}}}
# start
opencode
```

For the Anthropic format: `"npm":"@ai-sdk/anthropic"`, the same base URL with `/v1`.

#### Goose

```bash
export GOOSE_PROVIDER=openai OPENAI_HOST=http://127.0.0.1:PORT OPENAI_API_KEY=local
export GOOSE_MODEL=MODEL GOOSE_CONTEXT_LIMIT=WINDOW
goose session
```

The host has no `/v1`. For the Anthropic format: `GOOSE_PROVIDER=anthropic ANTHROPIC_HOST=http://127.0.0.1:PORT ANTHROPIC_API_KEY=local`.

#### Cline CLI

```bash
cline auth -p openai -k local -b http://127.0.0.1:PORT/v1 -m MODEL
cline -i
```

#### Continue CLI

```yaml
# local.yaml, then start: cn --config local.yaml
name: local
version: 0.0.1
schema: v1
models:
  - {name: MODEL, provider: openai, model: MODEL, apiBase: "http://127.0.0.1:PORT/v1", apiKey: local}
```

The Continue repository says that it is no longer actively maintained.

#### Aider

```bash
export OPENAI_API_BASE=http://127.0.0.1:PORT/v1 OPENAI_API_KEY=local
aider --model openai/MODEL
```

#### OpenClaw

```bash
# ~/.openclaw/openclaw.json
{"agents":{"defaults":{"model":{"primary":"local/MODEL"}}},"models":{"mode":"merge","providers":{"local":{"baseUrl":"http://127.0.0.1:PORT/v1","apiKey":"local","api":"openai-completions","models":[{"id":"MODEL","name":"MODEL","contextWindow":WINDOW,"maxTokens":4000}]}}}}
# start
openclaw agent --local --session-id my-session -m "your prompt"
```

OpenClaw works in `~/.openclaw/workspace`, not in the current directory.

#### Hermes Agent

```yaml
# ~/.hermes/config.yaml, then start: hermes chat
model: {provider: local, default: MODEL, context_length: WINDOW}
providers:
  local: {base_url: "http://127.0.0.1:PORT/v1", api_key: local, api_mode: chat_completions, session_affinity_header: x-session-id}
```

Hermes needs a window of at least 64,000 tokens; with 32,000 it refused to send the request.
`session_affinity_header` makes it send its conversation ID, so a conversation stays one session.

### Read in the documentation only, not run

- Cline in VS Code: provider "OpenAI Compatible", base URL `http://127.0.0.1:PORT/v1`, any key, model ID `MODEL`
  ([documentation](https://docs.cline.bot/provider-config/openai-compatible)).
- Continue in VS Code and JetBrains: the same model entry as for its CLI in `config.yaml`
  ([documentation](https://docs.continue.dev/customize/model-providers/top-level/openai)).
- Zed: `language_models.openai_compatible.local` with `api_url` `http://127.0.0.1:PORT/v1` and `available_models`
  `[{"name":"MODEL","max_tokens":WINDOW}]`; the key is entered in the provider settings or `LOCAL_API_KEY`
  ([documentation](https://zed.dev/docs/ai/use-api-access)).
- Open WebUI: add an OpenAI connection with URL `http://127.0.0.1:PORT/v1` and any key; it reads the model list from
  `/v1/models`. From a Docker container the host is `host.docker.internal`, which a server that listens only on
  `127.0.0.1` refuses. The connection header `{"x-session-id": "{{CHAT_ID}}"}` gives each chat its own session
  ([connection](https://docs.openwebui.com/getting-started/quick-start/connect-a-provider/starting-with-openai-compatible),
  [headers](https://docs.openwebui.com/reference/env-configuration)).
- LibreChat: a custom endpoint in `librechat.yaml` with `name`, `apiKey`, `baseURL: "http://127.0.0.1:PORT/v1"` and
  `models.default: ["MODEL"]`; `headers: {x-session-id: "{{LIBRECHAT_BODY_CONVERSATIONID}}"}` gives each conversation its own
  session. The same Docker remark applies
  ([documentation](https://www.librechat.ai/docs/quick_start/custom_endpoints)).

### Does not work

- Cursor sends every request, also with an own key, through its own servers, which cannot reach `127.0.0.1`
  ([documentation](https://cursor.com/help/models-and-usage/api-keys), which now opens the Grok Build help).
