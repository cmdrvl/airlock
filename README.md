# airlock

![airlock: model boundary attestation. A painterly dashboard with a literal two-door airlock: LOCAL SIDE on the left holding four derived artifacts (schema_summary.json, shape_report.v0.json, rvl_report.v0.json, canon_mapping.v0.json) plus six raw files marked LOCAL ONLY, and MODEL SIDE on the right showing the model endpoint, tokens crossed, and request id. The chamber between the doors records the manifest assembly with bytes, prompt text length, endpoint, and timestamp. A what-crossed and what-did-NOT-cross split panel sits to the right. A customs declaration form on the desk lists every artifact that crossed with operator signature and a DECLARED rubber stamp.](docs/images/airlock.webp)

> *You can tell people the model never saw the document. Airlock lets you prove it.*

<div align="center">

[![CI](https://github.com/cmdrvl/airlock/actions/workflows/ci.yml/badge.svg)](https://github.com/cmdrvl/airlock/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![GitHub release](https://img.shields.io/github/v/release/cmdrvl/airlock)](https://github.com/cmdrvl/airlock/releases)

**Prove what crossed the model boundary.**

</div>

> **Try the interactive browser simulator:** Step through `airlock`'s local CLI rules offline at **[cmdrvl.com/tools/airlock/](https://cmdrvl.com/tools/airlock/)** (zero uploads; runs as a browser simulator of the native CLI) · Browse all 17 interactive CLI demos at **[cmdrvl.com/tools/](https://cmdrvl.com/tools/)**.

---

You can tell people "the model never saw the document."

Airlock exists so you can **prove it**.

Airlock is the `cmdrvl` spine tool for **boundary attestation on model
inputs**. Every model interaction produces a manifest showing:

- the exact prompt payload that crossed
- the exact request payload that crossed
- the exact upstream artifacts that influenced it
- the exact claim level earned
- the exact prompt provenance map showing why each exposed fragment was admitted

That changes the conversation from:

- "trust us, the document never went into the model"

to:

- "inspect the manifest for the exact request that crossed the boundary"

## Install

### Homebrew (Recommended)

```bash
brew tap cmdrvl/tap
brew install cmdrvl/tap/airlock
```

### From Source

```bash
cargo install --git https://github.com/cmdrvl/airlock --tag v0.4.0
```

### Verify

```bash
airlock --version
# airlock 0.4.0
```

## Quick Start

```bash
# 0. Once per machine: create the Ed25519 key that `verify` signs manifests with
airlock keygen

# 1. Assemble a prompt payload from telemetry inputs + policy
airlock assemble \
  --policy rules/tournament_baseline.yaml \
  --input strategy_space.json \
  --out prompt_payload.json \
  --provenance-out prompt_provenance.json \
  --not-crossed-out not_crossed.json

# 2. Verify the boundary after transport wrapping (signs the manifest)
airlock verify \
  --policy rules/tournament_baseline.yaml \
  --prompt prompt_payload.json \
  --provenance prompt_provenance.json \
  --request request.json \
  --not-crossed not_crossed.json \
  --out airlock_manifest.json

# 3. Explain the manifest in human-readable form
airlock explain --manifest airlock_manifest.json

# 4. Check the manifest's signature against the public key
airlock verify-manifest airlock_manifest.json
```

`verify` signs by default and refuses to run without a usable key, so step 0 is
needed unless you pass `--no-sign` (for CI, which has no key) to get an unsigned
manifest. Step 4 and the `--not-crossed-out` / `--not-crossed` pair are optional.

### Send

`airlock send` is `verify` plus the transmission, in one process, so the bytes
that were judged are the bytes that crossed. It builds the request from the
assembled prompt, runs the same checks as `verify`, POSTs the RFC 8785 canonical
request, and writes a manifest saying what crossed.

```bash
# transport.json: api_key_env names the environment variable that holds the key
# {"adapter": "openai_chat_completions", "model": "gpt-5",
#  "url": "https://api.openai.com/v1/chat/completions", "api_key_env": "OPENAI_API_KEY"}

airlock send \
  --policy rules/tournament_baseline.yaml \
  --prompt prompt_payload.json \
  --provenance prompt_provenance.json \
  --transport transport.json \
  --out airlock_manifest.json \
  --request-out request.json \
  --response-out response.json \
  --require-claim STRICT_TELEMETRY_ONLY
```

The manifest's `transmission` member records the endpoint host, the request's
size and hash, when it was sent, the response status, size and hash, and the
latency (see [Manifest versions](#manifest-versions)). `request.json` holds the
exact bytes that were sent and is the manifest's `replay_ref`.

Read [`airlock send`](#airlock-send) before relying on it: what it attests is
narrower than "the exchange", and a failed exchange is recorded as "may have
been sent", not as "was not".

### Egress gate

`airlock gate` exposes a loopback HTTP proxy for SDK driven conversations. Select
one of its two explicit evidence contracts:

```bash
# Screen each JSON turn against policy and detector packs.
airlock gate --mode policy-proxy \
  --policy rules/tournament_baseline.yaml \
  --transport provider.json \
  --upstream https://api.openai.com \
  --protected-bloom protected-corpus.bdbl

# Forward only request bodies whose canonical JSON hash appears in a bound verified manifest.
airlock gate --mode strict-manifest \
  --manifest-dir ./verified-manifests \
  --upstream https://api.openai.com
```

The listener binds to loopback only. Policy-proxy mode uses the pinned shared
`boundary-detectors` packs, policy denylists, and an optional opaque BDBL v1
shingle filter from veil. Invalid, oversized, or unreadable Bloom files prevent
startup; forbidden-policy, detector, and protected Bloom matches block the
turn with HTTP 403 and a redacted gate receipt. Base64 media and remote image or
document references are denied unless the policy explicitly sets
`allow_multimodal: true`. The optional
`protected_bloom_min_hits` policy field defaults to 8.
Policy regexes also run against bounded base64 and hex decode candidates;
detector packs recursively decode and rescan within their configured limits.
Generic detector packs are opt-in through the policy's `detectors` list. A
`detectors_warn_only` pack still records redacted findings with its JSON pointer
and matched-span hash in the gate receipt, then permits the request to continue;
other findings remain blocking.

Strict-manifest mode only accepts manifests with `binding_status: BOUND` and a
supported achieved claim. The gate parses each request as JSON and hashes its canonical representation.
After screening or a manifest match, it forwards those canonical JSON bytes so
the upstream receives the content Airlock checked.

Strict-manifest mode also checks the signature of each manifest that carries one,
when it has a key to check against: `--pubkey PATH`, or else the default
`~/.cmdrvl/secrets/airlock/ed25519.pub` (the public half `airlock keygen` writes)
if that file exists. A manifest whose signature does not verify under that key,
because it was altered after signing or signed by another key, stops the gate at
startup with the file named on stderr; it is not skipped. A key that is named but
cannot be read, or whose file is not a key, stops the gate too. An unsigned
manifest is always accepted: the gate never requires a signature, and with no key
configured it checks none and says so on stderr. `GET /airlock/health` reports
`signature_key`, the fingerprint of the key in use, or `null`. The check runs once,
when the manifests are loaded at startup, and `--pubkey` is refused in
policy-proxy mode. The key is the one the operator configures: a signature that
verifies shows the manifest is unaltered since that key signed it, not who signed.

A strict-manifest request the gate will not forward (no matching manifest, a
manifest below `--require-claim`, an unreadable, malformed or oversized body, an
invalid target) is refused with HTTP 403 and code `E_GATE_DENIED`; policy-proxy
refusals keep `BOUNDARY_FAILED`. `--require-claim RAW_DOCUMENT_ABSENT|STRICT_TELEMETRY_ONLY`
sets the lowest claim a matching manifest may carry (strict-manifest only).
`--max-request-bytes` caps the request body: 32 MiB by default in strict-manifest
mode, and policy-proxy mode keeps its 4 MiB scan limit and refuses a larger value.
A tripped size cap or upstream timeout is recorded in the receipt's `limit`.
`GET /airlock/health` answers 200 with the mode and what the gate enforces, and
writes no receipt. See `docs/deploy/egress-firewall.md` for running the gate as
the only route to a provider.

The gate connects to `--upstream` directly. It does not read `ALL_PROXY`,
`HTTPS_PROXY`, `HTTP_PROXY` or `NO_PROXY` from its environment, so a variable left
set for the gate account cannot send provider traffic somewhere the firewall rule
does not name. To go through a proxy, pass `--upstream-proxy http://host:port`
(`http` or `https`, no credentials, path, query or fragment; `socks5` is refused at
startup). The proxy is outside what Airlock verifies.

A strict-manifest gate also checks the conversation behind a chained turn (an
`airlock.v0.4` manifest, see Chained turns). It forwards such a request only if it
forwarded the reply that turn follows, and the same for every earlier turn back to
the first. A request whose manifest has no chain link (a first turn, or any v0.2 or
v0.3 manifest) is not checked this way. To make that possible:

- put each chained turn's prompt provenance file (`assemble --provenance-out`) in
  `--manifest-dir` next to its manifest. The gate reads both, as `chain verify`
  does, and any other JSON file there still stops startup;
- keep the same `--out-dir` from one run of the gate to the next. The gate knows an
  exchange because it forwarded it in this run, or because it finds its receipt in
  `--out-dir` at startup. It loads manifests once, at startup, so a new turn's
  manifest needs a restart, and a gate started on an empty `--out-dir` has forwarded
  nothing yet.

Only a 2xx response to a request that matched a manifest counts. A request that
fails this check is refused with HTTP 403 `E_GATE_DENIED`, finding class
`CONVERSATION_CHAIN`, and never reaches the upstream: `REQUEST_CHAIN_UNRESOLVED`
when a link cannot be followed (a manifest or provenance file is missing or they
disagree; stderr names the same reason `chain verify` would), or
`REQUEST_CHAIN_RESPONSE_NOT_FORWARDED` when every link resolves but this gate never
forwarded the reply. The limits: the gate receipt is unsigned, so whoever can write
`--out-dir` can add an exchange to it; if two manifests in the directory are for the
same request bytes the gate uses one of them (the stronger claim, else whichever it
read first) and checks the chain only for that one; and the gate holds about 200
bytes in memory per exchange it has seen.

`--witness-lookup` (strict-manifest only) lets the gate also find manifests through
the witness ledger, the file `airlock verify` and the gate both append to
(`EPISTEMIC_WITNESS`, or the default ledger). `verify` records the absolute paths of
the manifest it wrote and of the prompt provenance it read. At startup the gate reads
the ledger and loads a file a record names only if the file's bytes still hash to
that record's output hash. The file then passes the same checks as one in
`--manifest-dir`, and a request still matches only by its canonical hash against a
loaded manifest's own `request_payload_hash`: the ledger says where to look, never
which request to admit. A file that is gone, changed since `verify` wrote it, or not a
manifest is skipped and named on stderr; a ledger that cannot be read stops the gate.
A record written before this version names no path and is ignored. The ledger is a
locator, not a source of trust: whoever can append to it and write the file it names
can add a manifest, as whoever can write `--manifest-dir` can, and the gate does not
check the ledger's `prev_hash` chain.

The optional `--transport` declaration pins a provider adapter, or supplies
the JSON pointers required by `generic_json`. Without it, the gate selects a
provider adapter from each request's shape and refuses conflicting
provider-specific shapes.

Allowed responses stream through the proxy while Airlock hashes the bytes: an
HTTP/1.1 client gets each piece as it arrives (a server-sent-event stream is not
held until it ends), and if the upstream cuts a response short the client's
chunked body ends in a malformed chunk, so it reports a protocol error and does
not read a partial reply as complete. An HTTP/1.0 client gets the whole
response at the end instead. Gate
receipts are written under `airlock-gate/` by default, and witness records
include the gate mode, claim, request/response hashes, and request/response
byte counts. Authorization and provider key headers are forwarded but never
included in receipts or witness records. Set `--no-witness` to opt out of the
local ledger. `airlock explain --manifest <receipt>` describes a gate receipt.

### Doctor

```bash
airlock doctor [--json]
airlock doctor capabilities --json
airlock doctor triage --json
airlock doctor robot-docs
airlock capabilities --json
airlock robot-docs guide
```

The doctor surface is read-only. It does not read policy, prompt, provenance,
request, or manifest files; it does not open or append witness ledgers; and it
does not expose `doctor --fix`.

Every JSON doctor report is a `cmdrvl.doctor.v1` document (`schema_version`,
`mode`, `tool`, `tool_version`, `healthy`, `findings[]`). `doctor --json` is mode
`health`; `doctor capabilities --json` is mode `capabilities` and carries the
`operator.v1` contract in `contract`; `doctor triage --json` is mode `triage` and
carries `next_actions`. `healthy` is false exactly when a finding has severity
`error`. Exit `0` is healthy, `1` is unhealthy, `2` is a usage error only.

`airlock capabilities --json` emits the `operator.v1` contract, byte-identical to
`airlock --describe`. `airlock robot-docs guide` prints the compact agent
reference. `doctor health`, `doctor --robot-triage` and `airlock --robot-triage`
remain as deprecated aliases (`--robot-triage` is `doctor triage --json`).

The pre-v1 doctor `schema` id is superseded by `schema_version`, and the old
string-valued `contract` field is now `read_only_contract` (`contract` carries the
`operator.v1` document in capabilities mode). The other detail fields (`ok`,
`status`, `read_only`, `witness`, `config_footprint`, `side_effects`, `fixers`,
`checks`) are unchanged.

### Configuration Footprint

Airlock has no durable config file, cache, or lock file; while it appends a
witness record it holds an advisory lock on the ledger file itself. It manages
two paths under your home directory: the shared spine witness ledger
`~/.cmdrvl/state/witness/witness.jsonl`, and the manifest signing key pair in
`~/.cmdrvl/secrets/airlock/` (`ed25519.key`, mode 0600, and `ed25519.pub`).
`airlock keygen` is the only command that creates the secrets directory, and it
never overwrites a key. `doctor` lists the directory under
`config_footprint.managed_secret_paths` without opening it. On Unix, Airlock
refuses to use a signing key that group or others can read.

`EPISTEMIC_WITNESS` remains an explicit operator override. When the override is
not set, first use copies a legacy `~/.epistemic/witness.jsonl` or
`.epistemic/witness.jsonl` ledger into the canonical path, leaves the legacy file
in place, and records path-only migration/deprecation events under
`~/.cmdrvl/migrations/applied.jsonl` and
`~/.cmdrvl/notices/deprecated-paths.jsonl`.

Example output from `airlock explain`:

```text
AIRLOCK

Claim achieved: RAW_DOCUMENT_ABSENT
Boundary mode: ANNOTATED

Raw document artifacts: absent
Derived filing text: present

Bytes crossed: 18204
Attestation: self_attested (written by airlock verify, not by a send or gate receipt)
Signature: ed25519 by blake3:9f8e7d... (explain does not check it; run airlock verify-manifest)
Left out of the request: 2 fields (values are never stored):
  - html_path [FORBIDDEN_KEY] blake3:9451fd...
  - operator_note [NOT_ALLOWED] blake3:e492e0...

Why strict telemetry-only was not earned:
  - mutator_context.challenge_observation
  - mutator_context.challenge_profile.layout_notes[0]

Prompt provenance:
  - 27 prompt fragments emitted
  - 25 TELEMETRY
  - 2 DERIVED_TEXT

Policy: tournament_baseline (blake3:a1b2c3...)
Manifest hash: blake3:d4e5f6...
```

That is the point of the tool. Not just "the request looked okay," but "here is
the exact claim, the exact blocker, and the exact provenance of what crossed."

## Why Airlock Exists

Teams already know how to describe clean-room boundaries verbally:

- "the filing never goes into the model"
- "the model only sees metadata"
- "we keep the sensitive content outside the AI system"

Those are policy claims.

Airlock turns them into **mechanical claims with replayable proof artifacts**.

It does not score model outputs. It does not benchmark parser quality. It does
not seal evidence packs. It proves one narrow, high-value thing:

**what the model was exposed to, and what it was not exposed to.**

## The Core Idea

Airlock sits at the seam between deterministic evidence and model execution:

```text
document zone
  -> deterministic extraction / routing / benchmark / verify / assess
  -> bounded telemetry artifacts
  -> airlock assemble
  -> airlock verify
  -> model request / model response
  -> downstream evaluation / sealing / catalog
```

Upstream tooling can see the document.

Airlock proves what is allowed to cross into the model zone.

## What Makes Airlock Different

- **Inspectable boundary claims**: not generic "safe" or "unsafe", but explicit
  claim levels with deterministic verdicts.
- **Proof-carrying prompts**: Airlock emits `prompt_provenance.json`, a source
  map for the model boundary. Every prompt fragment has provenance.
- **Honest trust ceilings**: `RAW_DOCUMENT_ABSENT` and
  `STRICT_TELEMETRY_ONLY` are different claims and are not collapsed.
- **Thin adapter boundary**: model-vendor request formatting stays at the edge.
  The proof substrate stays vendor-neutral.
- **Native spine integration**: Airlock artifacts flow into
  `vacuum -> hash -> lock -> pack -> catalog`, not replace that chain.
- **Deterministic by design**: same inputs always produce the same prompt
  payload hash, the same provenance, and the same manifest.

## The Three Claim Levels

Airlock uses a strict claim hierarchy:

```text
BOUNDARY_FAILED < RAW_DOCUMENT_ABSENT < STRICT_TELEMETRY_ONLY
```

### `BOUNDARY_FAILED`

Forbidden material was detected in the request boundary. Airlock still emits a
manifest. The manifest is the record of failure.

### `RAW_DOCUMENT_ABSENT`

The model did not receive raw filing HTML, PDF paths, page images, SEC archive
URLs, section HTML, or row-level extracts.

### `STRICT_TELEMETRY_ONLY`

The stronger claim: the model saw only structured telemetry, with no
filing-derived descriptive prose crossing the boundary.

## Boundary Modes

Boundary mode declares how much filing-derived prose is allowed to cross the
boundary during prompt assembly.

### `ANNOTATED`

Structured telemetry plus bounded derived prose. This is the honest mode when
natural-language structural observations still carry real signal. Claim ceiling:
`RAW_DOCUMENT_ABSENT`.

### `TELEMETRY_ONLY`

Structured telemetry only. No filing-derived prose crosses. This is the
stronger trust contract. Claim ceiling: `STRICT_TELEMETRY_ONLY`.

Boundary mode is not a quality judgment. It is a declared exposure contract.

## CLI Reference

### `airlock assemble`

Deterministic prompt assembly from policy + inputs.

```bash
airlock assemble \
  --policy <PATH>           # Boundary policy (YAML)
  --input <PATH>...         # Input artifacts (JSON, one or more)
  --out <PATH>              # Output prompt_payload.json (alias: --output)
  --provenance-out <PATH>   # Output prompt_provenance.json
  --boundary-mode <MODE>    # ANNOTATED (default) or TELEMETRY_ONLY
  --system-prompt <PATH>    # Optional system prompt file
  --not-crossed-out <PATH>  # Optional: write the inventory of input fields that did not cross
  --prior-receipt <PATH>    # Chained turn: gate receipt that recorded the earlier response
  --response <PATH>         # Chained turn: that response body, exactly as received
  --response-adapter <NAME> # Chained turn: openai_responses or anthropic_messages
  --prior-manifest <PATH>   # Chained turn: the earlier turn's manifest
  --tool-result <ID=PATH>   # Chained turn, repeatable: a tool result answering a call in the response
  --no-witness              # Skip witness ledger recording
```

`--not-crossed-out` writes an `airlock.not_crossed.v1` file listing every input
field that did not reach the prompt: its path, the hash of the input artifact it
came from, the hash of its value, and why it stayed behind. The values themselves
are never written. Pass the file to `verify --not-crossed`.

#### Chained turns

A later turn of a conversation can carry the model's earlier reply. Pass
`--prior-receipt`, `--response`, `--response-adapter` and `--prior-manifest`
together (all four or none), and `--tool-result` only alongside them. `assemble`
refuses (exit `2`, before it writes anything) unless the receipt records an
admitted 2xx exchange, the receipt's `response_hash` is the hash of the
`--response` bytes, and the hash of `--prior-manifest` is the receipt's
`matched_manifest_hash`.

The reply's text and tool calls enter the prompt under `prior_turn`, and prompt
provenance records them as `MODEL_OUTPUT`. Each `--tool-result` enters as
`TOOL_RESULT`: `PATH` is a UTF-8 text artifact embedded verbatim, and
`TOOL_USE_ID` names the call in the response that it answers. Provenance also
carries a chain link, the hash of the prior manifest and a `turn_index`, which
`verify` copies into the manifest it writes. A manifest with a link is
`airlock.v0.4` (see Manifest versions).

What the claim does with an earlier turn:

- Model output is scanned like any other text. Forbidden keys and patterns, and
  an enforced detector hit anywhere in it, fail the boundary. It counts as
  screened only if the policy enables a detector pack that is not warn-only and
  no pack reported a hit in it. Unscreened model output caps the claim at
  `RAW_DOCUMENT_ABSENT`, so a policy with no blocking detector pack never reaches
  `STRICT_TELEMETRY_ONLY` on a chained turn.
- A tool result keeps the strict claim reachable only if the policy's
  `declared_tool_results` lists the blake3 hash of its exact bytes. An undeclared
  tool result is still admitted, but caps the claim at `RAW_DOCUMENT_ABSENT`.
  Declaring a result does not exempt it from the detector packs.

The gate receipt is unsigned JSON. These checks show that the hashes of the
response, the receipt and the prior manifest agree with each other. They do not
show who wrote the receipt, so the link is only as strong as your custody of that
file. `airlock chain verify` rechecks a whole conversation later. A strict-manifest
gate checks the same links live, as described under `airlock gate`.

### `airlock verify`

Verify a prompt + request against policy and emit a manifest.

```bash
airlock verify \
  --policy <PATH>           # Boundary policy (YAML)
  --prompt <PATH>           # prompt_payload.json from assemble
  --provenance <PATH>       # prompt_provenance.json from assemble
  --request <PATH>          # Transport-wrapped request (JSON)
  --out <PATH>              # Output airlock_manifest.json (alias: --output)
  --require-claim <LEVEL>   # Optional: fail if claim is below this level
  --not-crossed <PATH>      # Optional: not_crossed.json from assemble --not-crossed-out
  --no-sign                 # Write the manifest without a signature (for CI without a key)
  --no-witness              # Skip witness ledger recording
```

Before deriving a claim, `verify` unwraps the transport request through its
adapter and compares every message, in order, with the assembled prompt. This
includes the system prompt. It also flags top-level request fields outside
the adapter's declared transport schema. The manifest records
`binding_status: BOUND` for an exact match. Any missing, appended, reordered,
or altered message, or undeclared transport field, produces a
`REQUEST_UNBOUND` finding, records `binding_status: UNBOUND`, and sets the
achieved claim to `BOUNDARY_FAILED`. The finding does not echo the altered
message content. [docs/tamper-matrix.md](docs/tamper-matrix.md) lists what the
real binary produced for each of these tampers and for content leaks the
detectors and patterns catch, in both boundary modes. CI regenerates it, so it
cannot drift from the tests. It also records what is not caught: the blobs pack
does not flag a base64 run shorter than 512 characters, and the policy cannot
change that.

`verify` writes an `airlock.v0.3` manifest (see [Manifest versions](#manifest-versions)).
`--not-crossed` copies the entries of an inventory from `assemble --not-crossed-out`
into it. `verify` refuses (`E_BAD_PROVENANCE`) an inventory that belongs to a
different policy, prompt payload, or boundary mode, or that has a malformed entry.
Without `--not-crossed` the manifest records no inventory, which is not the same
as an empty one.

By default `verify` then signs the manifest with the key that `airlock keygen`
created. It loads that key before it reads any input, so with no usable key it
refuses (`E_BAD_INPUT`, `next_command: airlock keygen`) instead of quietly
writing an unsigned manifest. `--no-sign` writes the manifest without a signature.

### `airlock send`

Verify a prompt, transmit the request to a model endpoint, and record what
crossed.

```bash
airlock send \
  --policy <PATH>           # Boundary policy (YAML)
  --prompt <PATH>           # prompt_payload.json from assemble
  --provenance <PATH>       # prompt_provenance.json from assemble
  --transport <PATH>        # Transport declaration (JSON, below)
  --out <PATH>              # Output airlock_manifest.json (alias: --output)
  --request-out <PATH>      # The exact request bytes sent (owner-only); the manifest's replay_ref
  --response-out <PATH>     # Optional: the response body, only when received completely (owner-only)
  --require-claim <LEVEL>   # Optional: the minimum claim needed to send (default RAW_DOCUMENT_ABSENT)
  --not-crossed <PATH>      # Optional: not_crossed.json, as for verify
  --no-sign                 # Write the manifest without a signature
  --no-witness              # Skip witness ledger recording
```

**The transport file** names the adapter and endpoint. Members: `adapter`,
`model`, `url` and `api_key_env` are required; `params` (`temperature`,
`max_tokens` and `response_format` are typed, other members pass through to the
adapter), `headers`, `auth_header`, `timeout_seconds` (default 120, at most 900),
`max_response_bytes` (default 32 MiB, at most 256 MiB) and, for `generic_json`,
the same pointers `verify --transport` takes. An unknown member is refused. The
adapter must be named: `send` does not guess it.

**What `send` does, in order.** It refuses before it writes or sends anything for
a bad transport file, URL, key, input or output path. It then writes the request
bytes to `--request-out`. If the achieved claim is below `--require-claim` it
writes the manifest (`transmission.sent: false`, `CLAIM_BELOW_REQUIRED`), sends
nothing and exits `1`. Otherwise it writes a pre-send manifest and a `SENDING`
witness record, so a process killed during a model call that runs for tens of
seconds leaves evidence that something may be in flight, then POSTs, reads the
response, and replaces the manifest with the final, re-signed one.

**`--require-claim` defaults to `RAW_DOCUMENT_ABSENT`.** A request that failed
the boundary check is not sent unless you pass `--require-claim BOUNDARY_FAILED`.

**The credential.** The API key is read from the environment variable named by
`api_key_env` and goes only in a request header: `Authorization: Bearer` for the
OpenAI adapters, `x-api-key` (plus `anthropic-version`) for Anthropic,
`x-goog-api-key` for Gemini; `generic_json` has no default and requires
`auth_header`, which overrides any adapter's default (`Bearer <key>` for the name
`authorization`, the bare key for any other). It is never in
the manifest, the witness record, the request or response file, stdout or
stderr. A transport file may not set credential or framing headers itself.

**The endpoint.** The URL must be `https`, except to a loopback host, and may not
carry credentials, a query or a fragment. A refused URL is never quoted back in
the refusal. Redirects are not followed: a 307 would re-send the body to a host
the transport file did not name, so a 3xx is recorded as the response it is.

**Exit codes.** `0`: the exchange completed and a response arrived (an HTTP 500
is a completed exchange; read `transmission.response_status`). `1`: the claim was
below `--require-claim` and nothing was sent. `2`: a refusal. An `E_TRANSPORT`
refusal carries `detail.sent`: `false` means the body was certainly never written
(no connection was made), `true` means it may have reached the endpoint. A write
failure after a completed exchange is `E_BAD_INPUT` with `sent` and the
`transmission` in its detail.

**Witness outcomes** for `send`: `SENDING` (before the POST), then `SENT` (the
exchange completed, or a later write failed), `SEND_FAILED` (sent, no complete
response) or `NOT_SENT`.

**What `send` does not attest.**

- Only the request **body** is attested. Headers are not hashed or recorded.
- `send` honours `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY` like any
  HTTP client, and the manifest records the endpoint host, not a proxy the bytes
  went through.
- `sent: true` means the body may have reached the endpoint. After connect, any
  failure that cannot rule the write out (a TLS error, a reset, a timeout) is
  recorded as sent with no response, so the manifest over-reports what crossed
  and never under-reports it.
- `response_hash` covers the response body as received, not that it is correct.
- No overall timeout is set, only per-phase ones, because an overall timeout that
  fires during a stalled connect looks the same as a stall after the body went out.

### `airlock explain`

Manifest rendering as human-readable text or deterministic explanation JSON.

```bash
airlock explain --manifest <PATH> [--json]
```

`--json` emits `airlock.explain.v1`, including the achieved claim, boundary
mode, manifest hash, proof hashes, blocked paths, findings, provenance summary,
and next commands.

For an `airlock.v0.3` manifest, `explain` also shows `bytes_crossed`,
`attestation`, the signature's algorithm and signer fingerprint, and what was
left out of the request: path, reason and value hash per field, never a value.
A missing inventory reads "not recorded" and an empty one reads "nothing", because
they are different claims. `--json` adds `bytes_crossed`, `attestation`,
`not_crossed` and `signature`, with `null` for a member the manifest lacks
(`signature: null` is an unsigned manifest; `not_crossed: null` is a `verify` run
that was given no inventory; `[]` means nothing was left out). `signature.checked`
is always `false`: `explain` does not verify the signature, `verify-manifest` does,
and the signature bytes are not repeated. An `airlock.v0.2` manifest explains
exactly as it did before v0.3.

A manifest written by `airlock send` also gets a `Transmission:` block: `SENT` or
`NOT SENT`, the endpoint host, when, the request's size and hash, and the response's
status, size and hash. A failed exchange reads "the request body may have reached
the endpoint", never "delivered". `--json` adds a `transmission` member, left out
(not `null`) for a manifest that has none, so every other manifest explains exactly
as before.

`--manifest` also accepts an `airlock.gate.v1` gate receipt. The output then says
what the gate did (denied, forwarded, forwarded with an incomplete response, or
authorized but not delivered), the request and response sizes and hashes, the
matched manifest, any limit that tripped, and why each finding was raised;
`--json` emits `airlock.explain_gate.v1`.

### `airlock keygen`

Create the Ed25519 key pair that `verify` signs manifests with.

```bash
airlock keygen
```

Writes `ed25519.key` (the secret seed, hex, mode 0600) and `ed25519.pub` under
`~/.cmdrvl/secrets/airlock/` and prints JSON with the public key, its fingerprint
(`blake3:` over the 32 raw public-key bytes) and both paths. The secret is never
printed. `keygen` refuses (`E_BAD_INPUT`) when either file already exists, because
it never overwrites a key, and when the home directory is not set. It records
nothing in the witness ledger.

### `airlock verify-manifest`

Check the signature on a manifest.

```bash
airlock verify-manifest <MANIFEST> [--pubkey <PATH>]
```

`--pubkey` defaults to `~/.cmdrvl/secrets/airlock/ed25519.pub`. A valid signature
exits `0` with `{"command":"verify-manifest","verified":true,...}` naming the
signer fingerprint. Anything else is a refusal (exit `2`): `E_BAD_MANIFEST` with
`detail.reason` one of `unsigned`, `signature_mismatch`, `fingerprint_mismatch`,
`unsupported_manifest_version`, `unsupported_algorithm`, `malformed_signature` or
`not_an_object`, or `E_MISSING_FILE` for a missing manifest or key.

The signature covers the RFC 8785 canonical JSON of the whole manifest with its
`signature` member removed, so changing any other member, including one this
version does not know about, fails it. The public key is not embedded in the
manifest. The `public_key_fingerprint` it records only lets a wrong key fail with
`fingerprint_mismatch` instead of `signature_mismatch`; it sits inside the
excluded member, so the signature, not the fingerprint, is what authenticates.
Verification uses the strict Ed25519 check, so a small-order public key cannot
forge a signature. An `airlock.v0.2` manifest has no signature and is refused as
`unsupported_manifest_version`.

One limit to know: `verify-manifest` checks the parsed JSON, so a manifest with a
repeated object key is read as `serde_json` reads it (the last value wins) and is
not rejected. `verify-manifest` records nothing in the witness ledger.
`airlock gate` accepts `airlock.v0.2`, `airlock.v0.3` and `airlock.v0.4` manifests
and, in strict-manifest mode, checks a signed manifest's signature when a key is
configured (see Egress gate above); it never requires one.

### `airlock chain verify`

Check the chain of turns that a manifest belongs to.

```bash
airlock chain verify <MANIFEST> --manifest-dir <DIR> [--receipt-dir <DIR>] [--pubkey <PATH>]
```

`<MANIFEST>` is the newest turn's `airlock_manifest.json`. `--manifest-dir` holds
the earlier turns' manifests and their `prompt_provenance.json` files, all as
`*.json` files directly in that directory. Files are matched by content: an earlier
manifest is found by its hash and a provenance file by its hash, never by file
name or by the `prompt_provenance_ref` a manifest records. Other files in the
directory are ignored.

`chain verify` goes back from `<MANIFEST>` one link at a time until it reaches a
manifest with no `chain` member, which is the root (turn 0, any manifest version
the binary reads). For each manifest it checks, in this order:

1. the `chain` member agrees with the manifest's version (an `airlock.v0.4`
   manifest has one, an earlier version has none). The root is checked this way too;
2. with `--pubkey`, a signed manifest's signature holds. An unsigned manifest is
   reported as `unsigned` and is not refused, and without `--pubkey` the report says
   `not_checked`;
3. the prior manifest that `chain.prior_manifest_hash` names is in the directory,
   and `chain.turn_index` is one more than its index (1 after a manifest with no
   link);
4. the prompt provenance that the manifest names is in the directory and records
   the same link, and its `MODEL_OUTPUT` records name exactly one response hash,
   the response that turn admitted;
5. with `--receipt-dir`, some gate receipt in that directory names the prior
   manifest as its matched manifest and records that response hash. Without
   `--receipt-dir` the receipts are not checked, and the report says so.

Success exits `0` with one JSON line: `command`, `verified`, `manifest`,
`turn_index`, `links` (one entry per chained turn, newest first: `turn_index`,
`manifest_hash`, `file`, `prior_manifest_hash`, `response_hash`, `receipt_file`,
and `checks` with the result of each step), `root`, `receipts_checked`,
`signatures_checked` and `notes`. A chain that does not hold is a refusal (exit
`2`, `E_BAD_MANIFEST`), not a negative result. `detail.reason` is one of
`chain_shape`, `signature_invalid`, `prior_manifest_not_found`,
`turn_index_mismatch`, `provenance_not_found`, `provenance_chain_mismatch`,
`model_output_hash_missing`, `model_output_hash_ambiguous`, `receipt_not_found` or
`receipt_response_mismatch`, together with the `turn_index` and `manifest_hash` of
the manifest whose link failed. The manifest named on the command line can also be
refused as `not_a_manifest` or `unsupported_manifest_version`. A missing file or
directory is `E_MISSING_FILE`.

**An unsigned receipt is not authenticated.** A gate receipt (`airlock.gate.v1`)
carries no signature, so `chain verify` shows that the hashes of the manifests,
provenance files and receipts agree with one another, not who produced any of them.
Every successful report says so in `notes`. It does not re-run `verify` against the
prompt and request files, and it does not compare a receipt's `request_hash`.
`chain verify` is read-only: it writes nothing, records nothing in the witness
ledger, and fetches nothing.

### `airlock doctor`

Read-only health, capability, and robot triage checks for agents.

```bash
airlock doctor [--json]               # cmdrvl.doctor.v1, mode health
airlock doctor capabilities --json    # mode capabilities; `contract` = operator.v1
airlock doctor triage --json          # mode triage; `next_actions`
airlock doctor robot-docs
airlock capabilities --json           # operator.v1 contract, same as --describe
airlock robot-docs guide
```

Deprecated aliases: `airlock doctor health [--json]`, `airlock doctor
--robot-triage`, `airlock --robot-triage`.

### `airlock witness`

Query the spine-standard witness ledger, and check its hash chain.
By default this is `~/.cmdrvl/state/witness/witness.jsonl`; set
`EPISTEMIC_WITNESS` to use an explicit operator-supplied ledger path.

```bash
airlock witness query [--tool T] [--since T] [--until T] [--outcome O] [--input-hash H] [--limit N] [--json]
airlock witness last [--json]
airlock witness count [--tool T] [--since T] [--until T] [--outcome O] [--input-hash H] [--json]
airlock witness verify [--expect-head HASH] [--json]
```

#### The witness chain

Every record Airlock appends (`assemble`, `verify`, `send`, `gate`) carries a
`prev_hash`: `blake3:` and the hash of the exact bytes of the previous
*airlock* line in the ledger (without its newline), or 64 zeros for the first.
Other tools append to the same ledger without taking part, so their lines are
skipped, not linked. A ledger from before the chain is extended, not restarted:
the first chained record links to the last older Airlock line.

`airlock witness verify` walks the Airlock records and checks each link. It
exits `0` when the chain holds (or there are no Airlock records), `1` with
status `CHAIN_BROKEN` when a link does not, and `2` for an unreadable ledger or
a malformed `--expect-head`. A break is reported on the record *after* the one
that was edited, deleted, inserted or moved (`PREV_HASH_MISMATCH`), and a first
record that still names a predecessor means older records were cut off the
front (`FIRST_ENTRY_HAS_PREDECESSOR`). The report, text or `--json`, includes
the `head` hash and the counts. A record an older Airlock wrote, or one written
when the ledger could not be locked, has no `prev_hash`: that is a warning, not
a break, and the next record links over it.

Appends take an advisory lock on the ledger file, waiting up to 2 seconds, so
concurrent Airlock processes extend one chain. If the lock cannot be taken the
record is still appended, without `prev_hash`, and Airlock says so on stderr;
an append problem never changes a command's exit code.

**This is a tamper hint, not a proof.** It does not detect entries removed from
the end of the ledger, nor a ledger rewritten whole by someone who recomputes
every hash. It adds no signature and covers Airlock's records only. The one
defence against the first two is a head you kept somewhere the ledger's writers
cannot reach: `airlock witness verify --json` prints `head`, and
`--expect-head HASH` fails with `HEAD_MISMATCH` unless the chain ends there.
Trimming old records off the front of a ledger shows up as a break; moving the
whole file away starts a new chain.

### Introspection Flags

```bash
airlock --describe   # Emit operator.json (operator.v1 contract)
airlock --schema     # Emit the manifest JSON Schema
airlock --version    # Emit version string
airlock --robot-triage # Deprecated alias of `doctor triage --json`
```

Flag precedence: `--describe` > `--schema` > `--version` > subcommand.
`--robot-triage` is read-only and has no witness side effects.

`operator.json` conforms to the `spine-rules` `operator.v1` contract
(`schema_version`, `tool_version`, `commands`, `exit_codes`, `refusals`,
`env_vars`, `formats`, `side_effects`, `pipeline`). It is enforced in CI by
`tests/golden_rules.rs` (`golden_rules_suite!`) and `ast-grep scan`.

### Exit Codes

| Code | Domain | Meaning |
|------|--------|---------|
| `0`  | positive | `VERIFY_PASS` — achieved claim meets or exceeds requirement; also a healthy `doctor`; also any `witness query\|last\|count`, including one with no matching records, and a `witness verify` whose chain holds; also a `chain verify` whose links all hold; also a `send` whose exchange completed with a response (any HTTP status) |
| `1`  | negative | `VERIFY_PARTIAL` — achieved claim is below `--require-claim` (for `send`, nothing was sent); also an unhealthy `doctor`; also `witness verify` reporting `CHAIN_BROKEN` or `HEAD_MISMATCH` |
| `2`  | error | `REFUSAL` — structured error (bad input, missing file, etc.) or CLI usage error; also a `chain verify` whose chain does not hold (`E_BAD_MANIFEST`, never exit `1`) |

Refusals emit structured JSON to stdout with a `refusal.code` field
(`E_BAD_POLICY`, `E_MISSING_FILE`, `E_BAD_INPUT`, `E_TRANSPORT`, etc.).

### Environment

| Variable | Effect |
|----------|--------|
| `EPISTEMIC_WITNESS` | Override the witness ledger path (default `~/.cmdrvl/state/witness/witness.jsonl`) |
| `HOME` (or `USERPROFILE`) | Where the signing key pair lives, `~/.cmdrvl/secrets/airlock/`. `keygen`, `verify` and `verify-manifest` refuse when it is unset or empty; there is no relative-path fallback. |
| `SOURCE_DATE_EPOCH` | Unix seconds. Pins the `verify` manifest `timestamp`, so identical inputs produce a byte-identical manifest. A set but malformed value is an `E_BAD_INPUT` refusal (exit 2, `detail.env`/`value`/`expected`), never a silent fallback to the clock. Witness records keep the real wall clock. |
| the variable named by `api_key_env` | `send` reads its API key from here, only into a request header. A transport file naming an unset or empty variable is refused before anything is written. |
| `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY` (and lowercase) | `send` honours these like any HTTP client. The manifest records the endpoint host, not the proxy. `gate` never reads them: it connects to `--upstream` directly unless you pass `--upstream-proxy`, and names any of them that is set, never its value, on stderr at startup. |
| `NO_COLOR`, `TERM=dumb` | Airlock does not colorize output. No surface emits an ANSI escape when piped, with or without these set, and `NO_COLOR` wins over `CLICOLOR_FORCE` (regression-tested). |

## Transport adapters

`verify --transport <PATH>` accepts an optional JSON declaration with an
explicit adapter name and adapter-specific configuration. Without a declaration,
Airlock detects the provider request shape. `generic_json` requires declared
JSON pointers for system content and messages.

| Adapter | System content | Message/content encoding | Required configuration |
|---|---|---|---|
| `openai_chat_completions` | `messages` entries with role `system` | `messages[].content`; structured content is deterministic compact JSON text | Request `model`; no declaration for detected requests |
| `openai_responses` | Top-level `instructions` | `input` with message roles and text/image content parts | Request `model`; no declaration for detected requests |
| `anthropic_messages` | Top-level `system` | `messages[].content` text and typed image/document/tool blocks | Request `model`; no declaration for detected requests |
| `gemini_generate_content` | `systemInstruction.parts[].text` | `contents[].parts[]` text, inline data, or file references | Model resource in the request; no declaration for detected requests |
| `generic_json` | Declared JSON pointer | Declared message-array pointer and content pointers | `--transport` declaration with `adapter: generic_json` and pointers |

An explicit `adapter` in the transport declaration takes precedence over
shape detection. Otherwise Airlock detects Gemini from top-level `contents`,
OpenAI Responses from `input`, and Anthropic from `messages` when Anthropic-only
fields such as `system` or `stop_sequences` are present. A `messages` request
with only fields shared by Chat Completions and Anthropic defaults to Chat
Completions; declare `anthropic_messages` when that shared shape is Anthropic.
Conflicting provider-specific shapes refuse instead of choosing one.

## Proof-Carrying Prompt

This is the most important Airlock concept after the manifest itself.

Airlock emits three artifacts:

| Artifact | Purpose |
|----------|---------|
| `prompt_payload.json` | Deterministic model-facing content before transport wrapping |
| `prompt_provenance.json` | Source map: every prompt fragment traced to its upstream artifact, policy rule, and boundary class |
| `airlock_manifest.json` | Primary proof artifact: hashes, claim verdict, findings, blocked reasons, provenance summary |

The OpenAI Chat Completions adapter represents structured user-message content
as a single text content part containing deterministic compact JSON. Its
`unwrap()` method restores the assembled messages from that wire form so request
binding can compare them with the original prompt.

`prompt_provenance.json` records, for each emitted prompt fragment:

- where in the prompt it landed
- which upstream artifact produced it
- which source path it came from
- which policy rule admitted it
- which boundary class it belongs to (`TELEMETRY` or `DERIVED_TEXT`)

This is the difference between Airlock and the rest of the spine:

- `lock` / `pack`: provenance of truth
- `prompt_provenance.json`: provenance of exposure

If an auditor asks "what did the model actually see?", the answer is in
Airlock artifacts, not in operator memory.

### Manifest versions

`airlock.v0.2` is the earlier manifest. `airlock.v0.3`, which `verify` and `send`
now write, adds five members, none of which a v0.2 manifest may carry (the schema
forbids it). Existing v0.2 manifests stay valid and unchanged, and `airlock gate` reads
v0.2, v0.3 and v0.4 (below).

| Member | Meaning |
|--------|---------|
| `bytes_crossed` | Length in bytes of the RFC 8785 canonical request JSON that `request_payload_hash` covers |
| `attestation` | `self_attested`: written by `airlock verify`, or by `airlock send` when nothing was sent. `transmitted`: written by `airlock send` when `transmission.sent` is true. `gated` is reserved for gate receipts and is not written yet |
| `transmission` | Only a manifest written by `airlock send`. `sent` (true means the body **may** have reached the endpoint), `endpoint_host` (never the path, query or credentials), `request_bytes`, `request_hash`, and, when sent, `sent_at` and `latency_ms`. A completed exchange adds `response_status`, `response_hash` and `response_bytes` (all three or none). `error` is one of `CLAIM_BELOW_REQUIRED`, `CONNECT_FAILED` (both: not sent), `RESPONSE_TIMEOUT`, `RESPONSE_TOO_LARGE`, `TRANSPORT_ERROR` (sent, no complete response). `request_hash` is `request_payload_hash` and `request_bytes` is `bytes_crossed` |
| `not_crossed` | Only when `verify` was given `--not-crossed`: one entry per input field that did not cross, with `path`, `source_artifact_hash`, `value_hash` and `reason` (`NOT_ALLOWED`, `FORBIDDEN_KEY`, `DERIVED_TEXT_EXCLUDED` or `SHADOWED_BY_EARLIER_INPUT`) |
| `signature` | Absent under `--no-sign`. `{algorithm: "ed25519", public_key_fingerprint, value}` over the manifest without this member |

`airlock.v0.4` is a v0.3 manifest with one more member, `chain`:
`{prior_manifest_hash, turn_index}`. `verify` writes it only for a prompt that
`assemble` chained (see Chained turns), and a v0.4 manifest must carry it. Every
other manifest stays `airlock.v0.3`, byte-for-byte what v0.3 always wrote, and a
v0.3 manifest may not carry a `chain` member. `prior_manifest_hash` is the hash of
the earlier turn's manifest as the gate computes it: blake3 of the canonical JSON of
the parsed manifest, signature included. `turn_index` is 1 after a manifest with no
`chain` member and one more than the earlier manifest's index after that. The
signature covers `chain` like any other member, so editing either value fails
`verify-manifest`. `verify-manifest` checks v0.3 and v0.4 manifests alike.

`value_hash` is `blake3` over the RFC 8785 canonical JSON of the value that stayed
behind (an integer beyond 2^53, which that form refuses, hashes as its exact
decimal digits). The value itself is never stored, so the inventory proves a field
was left out and lets someone who holds the value confirm it was that one. It
covers the inputs `assemble` was given; it says nothing about anything else that
might have been left out of the request.

## Policy

Airlock policies are inspectable YAML files that define the boundary contract.
See [`rules/tournament_baseline.yaml`](./rules/tournament_baseline.yaml) for a
complete example.

```yaml
policy_id: tournament_baseline
version: airlock.v0

allowed_keys:
  - key_path: family_id
    description: Filing family identifier
    boundary_class: TELEMETRY

forbidden_keys:
  - html_path
  - section_html
  - pdf_path

forbidden_patterns:
  - pattern: "<[a-z][^>]*>"
    description: Raw HTML markup
  - pattern: "sec\\.gov/Archives"
    description: SEC archive URLs

derived_text_paths:
  - mutator_context.challenge_observation
  - mutator_context.challenge_profile.layout_notes

claim_levels:
  - BOUNDARY_FAILED
  - RAW_DOCUMENT_ABSENT
  - STRICT_TELEMETRY_ONLY

# Optional. Omitted or empty disables generic detector packs.
# detectors: [secrets, pii, tabular, blobs, paths]
# Optional subset of detectors; hits are reported without lowering the claim.
# detectors_warn_only: [pii]
# Optional repeated-row threshold for the tabular pack; defaults to 5.
# tabular_min_rows: 5
# Optional. Tool results (chained turns) whose exact bytes you vouch for.
# declared_tool_results:
#   - artifact_hash: blake3:<64 hex>   # blake3 of the tool result's exact bytes
#     description: Lineage lookup result for family F-17
```

Policies can also compose partial files with `extends: [path-or-id, ...]`.
References resolve relative to the declaring policy; scalar values come from
the child, while lists merge in stable order. Forbidden keys and patterns are
monotonic. Detector packs are opt-in and inherited by stable union. Enforced
detector hits lower the claim to `BOUNDARY_FAILED`; `detectors_warn_only` keeps
the hit in findings while preserving the claim. Findings include the detector
rule id, JSON path, and matched-span hash, never the sensitive value. The
resolved policy hash is independent of include order, and verify records each
source file hash in the manifest's upstream artifact inventory. `explain --json`
includes detector findings from the manifest.

`declared_tool_results` applies only to chained turns (see Chained turns). A tool
result passed to `assemble --tool-result` is declared when the blake3 hash of its
exact bytes is listed there, and only then can the turn reach
`STRICT_TELEMETRY_ONLY`. The list says that you vouch for those bytes; the
detector packs and forbidden patterns still run over them, and a hit still fails
the boundary. The hash is a local file's, so it says nothing about where the file
came from.

## What Airlock Proves vs. What It Does Not

### Airlock proves

- what exact prompt and request bytes crossed the boundary
- what upstream artifacts influenced those bytes
- what claim level was achieved
- why stronger claims failed
- which exact prompt fragments were `TELEMETRY` vs `DERIVED_TEXT`
- how many bytes crossed (`bytes_crossed`, v0.3)
- for a manifest written by `airlock send`: that the exact request bytes the manifest
  hashes were handed to the connection for the named endpoint host, or that nothing
  was (`transmission`, v0.3)
- which input fields stayed behind and why, by hash, when `verify` was given the inventory (v0.3)
- that a signed manifest has not changed since it was signed with a given key (`verify-manifest`)
- for a chained turn: which earlier manifest it follows and which response bytes
  it carried, by hash, and that those hashes agree with a gate receipt's
  (`chain verify`, v0.4)
- that a strict-manifest gate forwarded a chained turn only after it had forwarded
  the reply that turn follows, link by link, as far as the gate's own receipts go
  (see the limits under `airlock gate`)

### Airlock does not prove

- who holds the signing key, or that it was not copied: the key is local and
  self-issued, so a signature shows the manifest is unaltered since signing, not
  who signed it
- that a v0.3 manifest was witnessed by anything but `airlock verify` or
  `airlock send` (`attestation: self_attested` or `transmitted`): both are
  written by the process that made the request
- what a `send` request carried beyond its body: headers are not attested, and
  a proxy honoured from the environment is not recorded
- that the endpoint is the party it claims to be, beyond the TLS the platform
  verifies, or that the response is correct
- that a strict-manifest gate checked any signature: it does so only when a key
  is configured, and `GET /airlock/health` shows whether one was (`signature_key`)
- who wrote a gate receipt: an `airlock.gate.v1` receipt is unsigned, so a chained
  turn's link to its earlier response is only as strong as your custody of the
  receipt and the response file. `assemble` and `chain verify` show that the hashes
  agree, not that a gate produced them, and a gate that reads its own receipts back at
  startup trusts whoever can write its `--out-dir`
- that a tool result is true or came from the tool it names: `declared_tool_results`
  records that you vouch for those bytes
- that the witness ledger is complete or unaltered: the `prev_hash` chain
  (`airlock witness verify`) is a local tamper hint that misses removed tail
  entries and a ledger rewritten with recomputed hashes, unless you keep the
  head elsewhere and pass `--expect-head`
- that the source document is true
- that the parser extracted the right facts
- that the model response is correct
- that a downstream operator made a sound decision
- that shell execution is safe

Those are separate problems handled by other spine tools or by adjacent systems.

## Where Airlock Fits in `cmdrvl`

Airlock is a native spine primitive, not a generic wrapper around model APIs.

| If you need... | Use |
|----------------|-----|
| Enumerate artifacts in scope | [`vacuum`](https://github.com/cmdrvl/vacuum) |
| Compute exact content hashes | [`hash`](https://github.com/cmdrvl/hash) |
| Match artifacts to structural families | [`fingerprint`](https://github.com/cmdrvl/fingerprint) |
| Pin artifact identity and tool versions | [`lock`](https://github.com/cmdrvl/lock) |
| Seal evidence into an immutable bundle | [`pack`](https://github.com/cmdrvl/pack) |
| Score against frozen gold truth | [`benchmark`](https://github.com/cmdrvl/benchmark) |
| Make deterministic policy decisions over reports | [`assess`](https://github.com/cmdrvl/assess) |
| Prove what crossed the model boundary | `airlock` |

## First Reference Application

The first reference workflow is the BDC Schedule of Investments tournament.
That is the right starting point because the tournament already has
deterministic harnesses, frozen gold sets, zero-regression evaluation, sealed
evidence patterns, and real model-boundary sensitivity.

## Roadmap

v0.4.0 is the current release; see [CHANGELOG.md](./CHANGELOG.md). Next:

1. Seal integration with `pack` for immutable manifest bundles
2. Register Airlock proofs in catalog
3. Witness ledger rotation and archival

The implementation-grade detail lives in
[docs/airlock_plan.md](./docs/airlock_plan.md).

## Source of Truth

- **Spec and roadmap:** [docs/airlock_plan.md](./docs/airlock_plan.md)
- **Agent guidance:** [AGENTS.md](./AGENTS.md)
- **Harness-specific notes:** [Claude Code](./CLAUDE.md), [Gemini CLI](./GEMINI.md),
  [Codex](./CODEX.md)

If README and plan disagree, the plan wins.

## License

MIT

For the full toolchain guide, see the [Agent Operator Guide](https://github.com/cmdrvl/.github/blob/main/profile/AGENT_PROMPT.md). Run `airlock --describe` for this tool's machine-readable contract.

---

## Part of the CMD+RVL Open-Source Suite

- **Interactive browser simulator: [cmdrvl.com/tools/airlock/](https://cmdrvl.com/tools/airlock/)**
- **`veil`** ([simulator](https://cmdrvl.com/tools/veil/) · [GitHub](https://github.com/cmdrvl/veil)) — block direct agent reads of sensitive local files via Claude Code hooks
- **`lock`** ([demo](https://cmdrvl.com/tools/lock/) · [GitHub](https://github.com/cmdrvl/lock)) — pin artifact hashes, fingerprints, and tool versions into a self-hashed lockfile
- **`pack`** ([demo](https://cmdrvl.com/tools/pack/) · [GitHub](https://github.com/cmdrvl/pack)) — seal locks, reports, and profiles into an offline-verifiable evidence pack
- **`shape`** ([demo](https://cmdrvl.com/tools/shape/) · [GitHub](https://github.com/cmdrvl/shape)) — check schema, key, granularity, and type comparability before diffing
- **`rvl`** ([demo](https://cmdrvl.com/tools/rvl/) · [GitHub](https://github.com/cmdrvl/rvl)) — rank the smallest set of numeric cells explaining >=95% of change

**Pairing with hosted data & MCPs:** `airlock` attests what crossed a model boundary locally. When combining local client artifacts with external public datasets, pair it with [**Evidence MCP**](https://cmdrvl.com/tools/evidence/) (keyed upstream lineage) and the [**CMD+RVL MCP catalog**](https://cmdrvl.com/mcp-servers/). See a live `airlock.v0.3` manifest in [AI Needs More Structure](https://cmdrvl.com/blog/ai-needs-more-structure/) and architecture tradeoffs in [Open AI Stack vs. Hosted Workspaces](https://cmdrvl.com/compare/).

Browse all 17 interactive CLI demos at **[cmdrvl.com/tools/](https://cmdrvl.com/tools/)** or inspect the full open-source suite at **[github.com/cmdrvl](https://github.com/cmdrvl)**.

---

*`airlock` is part of the open-source toolchain from [CMD+RVL](https://cmdrvl.com) ([CLI demos](https://cmdrvl.com/tools/) · [MCP servers](https://cmdrvl.com/mcp-servers/) · [workshops & engagements](https://cmdrvl.com/packages/)). MIT-licensed. Contributions welcome from any practice or stack.*
