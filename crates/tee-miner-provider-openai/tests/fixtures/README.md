These fixtures are Groq responses captured on 2026-11-29, byte for byte. They hold no API key and no account data.

- `completion.sse` and `completion.json` come from the live step of the local CI gate,
  `.github/test-market-live-groq.sh`, with the TEST binaries and the runner of this tree. They are the bodies that
  the buyer double received through the seller program and the miner (`run/buyer.body` and `buyers/buyer-2.body` of
  the run), which forward the provider's bytes with every whole occurrence of the API key replaced. The requests
  asked `openai/gpt-oss-20b` for `Say hi.` with `max_tokens: 64`, `reasoning_effort: low` and `temperature: 0`;
  `completion.sse` streamed, `completion.json` did not. Groq answered them with `Content-Type: text/event-stream`
  and `Content-Type: application/json`. The step's final scan found the key in no file of the run.
- `error.json` is Groq's answer, `401` with `Content-Type: application/json`, to
  `{"model":"openai/gpt-oss-20b","messages":[{"role":"user","content":"Say hi."}],"max_tokens":16}` sent with curl
  to `https://api.groq.com/openai/v1/chat/completions` without an `Authorization` header.

They give the parser real Groq bytes: the usage in `x_groq.usage` and in `usage` of the last chunk, the reasoning
deltas, the non-streaming body and Groq's error object. Live key handling, model reporting and TEE qualification
remain separate acceptance work.
