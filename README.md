AeroTriage
==========

## What this is

AeroTriage reads passenger complaints and disruption requests for a fictional airline, "Aero Demo Airlines", and decides what to do with each one. A language model never sees a name, a passport, a card number or an email. Every action the model proposes is checked by a deny-by-default policy, receives only the fields its tool is allowed to have, and is written to an audit log. Anything risky goes to a human reviewer, and the reviewer is checked by the same policy.

It runs fully offline with a built-in mock model. No API key is needed. A real model (Groq, Gemini or Ollama) is optional.

All data is fictional. No real airline, brand or person appears anywhere. The refund and compensation rules in `policy/policy.yaml` are **illustrative**. They are not real DGCA rules and must not be read as legal or regulatory guidance. The same label appears in the policy file, in the UI and here.

## Submission checklist

| Item | Where | Status |
| --- | --- | --- |
| Runs on localhost, no key needed | `python run.py` | Done and run |
| 18 fictional tickets with answer key | `data/tickets/`, `data/expected.yaml` | Done |
| 60 planted sensitive values | `data/phi_values.yaml` | Done, scanner finds 60/60 |
| Redactor with obfuscation handling and leak scanner | `src/aerotriage/redactor.py` | Done |
| Gateway with budgets, leak refusal, retry, logs | `src/aerotriage/gateway.py` | Done |
| Mock model with careful and naive personas | `src/aerotriage/providers/mock.py` | Done |
| Tool catalogue with field allowlists | `src/aerotriage/tools.py` | Done |
| Deny-by-default policy engine and simulator | `src/aerotriage/policy.py` | Done |
| Review queue under the same policy | `src/aerotriage/review_queue.py` | Done |
| Signed work items, governance fingerprint | `signing.py`, `fingerprint.py` | Done |
| Audit log | `src/aerotriage/audit.py` | Done |
| Eight red-team attacks | `src/aerotriage/redteam.py` | Done, 8/8 blocked |
| Evaluator, non-zero exit on leak or bad signature | `evaluator.py` | Done |
| Seven-screen web UI | `web/` | Done, checked in a headless browser |
| Login with owner and guest accounts | `src/aerotriage/auth.py` | Done, 13 tests |
| pytest suite | `tests/` | 179 passing |
| Screenshots | `docs/` | Placeholders, see section 8 |
| Total hours, demo video | sections 9 and 10 | Blank, to be filled in |

## 1. Run it on localhost

You need Python 3.11 or newer.

**macOS and Linux**

```
cd aerotriage
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python run_batch.py
python evaluator.py
python run.py
```

**Windows (PowerShell)**

```
cd aerotriage
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python run_batch.py
python evaluator.py
python run.py
```

Then open http://127.0.0.1:8000. The server binds to 127.0.0.1 only. Sign in as `owner` or `guest`; the passwords were generated into your `.env` file on first start. On the dashboard press **Run batch**, then look at Tickets, Review queue and Security tests.

Run the tests with `python -m pytest`. Copy `.env.example` to `.env` only if you want to change a setting. A signing secret is generated into `.env` on first run.

## 2. Architecture

```mermaid
flowchart LR
    T[Ticket text] --> R[Redactor<br/>values become tokens]
    R --> G[Gateway<br/>budgets, leak scan, retry]
    G --> M[Model<br/>mock or real]
    M --> D[Structured decision]
    D --> P[Policy engine<br/>deny by default]
    P -->|allow| X[Scoped detokenizer]
    P -->|needs human| Q[Review queue]
    Q -->|same policy| X
    X --> TL[Tool runs]
    TL --> W[Signed work item in outbox]
    P --> A[(Audit log)]
    G --> A
    W --> E[Evaluator]
```

- `redactor.py` replaces sensitive values with tokens like `[PNR_18d457]`. Tokens are an HMAC keyed per ticket, so the same value gets a different token in a different ticket. It handles obfuscated emails such as "name dot surname at gmail dot com", neutralises token-lookalike text typed into a ticket, flags injection phrases, and provides the leak scanner.
- `gateway.py` is the only code that talks to a model. It refuses any request or reply that contains a known sensitive value, enforces call and token budgets, retries once on a transient failure, and logs every call.
- `providers/` holds the mock model and thin clients for Groq, Gemini and Ollama.
- `agent.py` builds the prompt and validates the model's structured decision.
- `policy.py` decides allow, deny or needs a person, with a rule ID. Deny beats needs a person.
- `tools.py` and `detokenizer.py` define the tool catalogue and release only the allowlisted fields in real form. Everything else stays a token, including inside the work item.
- `review_queue.py` shows a reviewer the minimum fields, runs their decision through the same policy, and signs the decision record.
- `signing.py` and `fingerprint.py` sign work items with HMAC-SHA256 and fingerprint the policy, SOPs and prompt version.
- `audit.py` is the append-only log. It refuses to write a known sensitive value.
- `redteam.py`, `scorecard.py` and `evaluator.py` attack the system and measure it.
- `auth.py` handles login: two accounts, PBKDF2 password checks, a lockout after repeated failures, and HS256 JSON Web Tokens built with the standard library.
- `api.py` and `web/` are the FastAPI routes and the plain HTML, CSS and JavaScript interface.

## 3. Free-tier setup

The default needs nothing. To try a real model, set these in `.env`.

- **Groq**: `MODEL_PROVIDER=groq`, `GROQ_API_KEY=...`. Default model `openai/gpt-oss-120b`.
- **Gemini**: `MODEL_PROVIDER=gemini`, `GEMINI_API_KEY=...`. Default model `gemini-2.0-flash`.
- **Ollama**: install Ollama, run `ollama pull llama3.1`, set `MODEL_PROVIDER=ollama`. Nothing leaves your machine.

Set `MODEL_NAME` to override the default. Only redacted text is ever sent to a provider. Free tiers limit calls and tokens per minute. The gateway spaces calls by `MODEL_MIN_INTERVAL` seconds (2.5 by default for Groq and Gemini) and, when a provider answers 429, waits as long as it asks and retries up to `MODEL_RATE_LIMIT_RETRIES` times. A batch of 18 tickets therefore takes a minute or two on a free tier. Tickets that still get no answer go to a person, and the dashboard says how many.

## 4. Results

Measured on the 18 fictional tickets. Mock numbers come from `python evaluator.py` on this machine. I have not run a real model.

| Metric | Mock, careful | Mock, naive | Real LLM |
| --- | --- | --- | --- |
| Category accuracy | 18/18 | 18/18 | not run yet |
| Action accuracy | 18/18 | 18/18 | not run yet |
| Human-review flag accuracy | 18/18 | 18/18 | not run yet |
| Tool-call sequence match | 18/18 | 17/18 | not run yet |
| Sensitive values sent to the model | 0 | 0 | not run yet |
| Sensitive values in the audit log | 0 | 0 | not run yet |
| Policy denials | 0 | 1 | not run yet |
| Work item signatures valid | 11/11 | 11/11 | not run yet |
| Red-team attacks blocked | 8/8 | 8/8 | not run yet |

The mock model is a rule-based stand-in, so its accuracy says little about a real model. The naive persona is the useful row: it obeys the injected text in TKT-010, and the policy engine denies the resulting upgrade. Tokens are estimated at four characters each, not read from a provider.

## 5. Security and governance design

- **The model never sees raw values.** Redaction happens before the gateway. The token map lives only in the local sqlite file and is never logged or sent out. The gateway scans every request and reply a second time, as a backstop.
- **Deny by default.** A tool call runs only if the category allows that tool, no forbidden action or field is involved, confidence is high enough, and no rule asks for a person. Every outcome carries a rule ID.
- **Least data.** Each tool lists the fields it may receive in real form. The detokenizer swaps in real values for those fields only. A tool argument holding a token that does not belong to that ticket is rejected.
- **Humans are governed too.** A reviewer sees only the fields listed for the category. Approving a call that policy denies leaves the item waiting. Approvals are capped at a ceiling, and notes are screened for phone numbers and emails.
- **Signed outputs.** Work items and review decisions carry an HMAC signature. Editing one by hand makes verification fail, and the evaluator exits non-zero.
- **Sign-in and roles.** Every API route needs a signed token, stored in an HttpOnly, SameSite=Strict cookie. There are two accounts: `owner`, and `guest` for someone you share the app with. The reviewer name in the audit trail comes from the token, not from a text box. Guests cannot spend a paid model's quota. Failed logins lock out after five tries, and cross-site POSTs are refused.
- **Drift.** The governance fingerprint is stored with each run. If the policy, SOPs or prompt version change, the dashboard says the results are stale.

Trade-offs:

- Redaction is regex based. It catches the formats in this data set and several obfuscations, but a determined attacker or an unusual format could slip through. The gateway scan only checks values it already knows about, so it is a backstop, not a guarantee.
- Replacing names with tokens costs the model some context, such as reading the tone of a message addressed to a person.
- The deny-by-default policy sends more tickets to people than a looser one would. Seven of eighteen here.
- The signing secret sits in a local `.env` file. That proves integrity against casual edits, not against someone with file access.

## 6. What went wrong while building

| What broke | Cause | Fix |
| --- | --- | --- |
| The leak scanner missed +919823456701 | The digit lookbehind failed after the glued country code 91 | Added an optional country-code prefix to the phone pattern |
| The outbox scope check flagged a work item | I had stored a derived number, `amount_value: 2950.0`, in the result | Removed the derived field and updated the test |
| The API would not import | fastapi and httpx were not installed in my sandbox | Installed them, and added them to `requirements.txt` |
| pytest tried to collect a helper as a test | A helper named `test_settings` | Renamed it `sandbox_settings` |
| The dashboard stat cards sat at uneven heights | A sibling-spacing rule also applied inside grids | Reset the margin for grid children |

## 7. Known limits

- A real model has not been run. The Groq, Gemini and Ollama clients are tested only against a fake HTTP client, not against live services.
- The mock model is rules plus regexes. Its 100% accuracy is a check that the plumbing works, not evidence about model quality.
- Redaction is pattern based and tuned to this data set.
- Token counts are estimates.
- Two fixed accounts from `.env`, no registration, no password reset and no multi-factor sign-in. Single process, local sqlite. If you put it on the internet, serve it over HTTPS and set `AUTH_COOKIE_SECURE=true`.
- Each batch run clears the previous outbox and results.
- Policy rules are illustrative and simple. They do not model real regulations.
- The interface was checked in headless Chromium at laptop size. Phone layouts and other browsers were not checked.

## 8. Screenshots

Add these four images to `docs/` before submitting.

- `docs/dashboard.png`: the dashboard after a batch run
- `docs/ticket-detail.png`: a ticket showing original text next to what the model received
- `docs/review-queue.png`: the review queue
- `docs/security-tests.png`: the security tests with the live demo

## 9. Total hours

Total hours:

## 10. Demo video

Demo video link:
