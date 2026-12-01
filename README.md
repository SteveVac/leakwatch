# LeakWatch

**A credential-leak honeypot for GitHub that measures how fast leaked secrets get found and abused, with a live public dashboard.**

Bots watch the public GitHub event stream and harvest every API key that gets pushed. LeakWatch leaks credentials on purpose. Each one is unique and grants no real access. It then records every attempt to use them, so it can answer these questions with real data:

- How many seconds pass between `git push` and the first attempt to use a leaked key?
- Does deleting the secret in a follow-up commit help? (Spoiler: the push event has already been scraped.)
- Which credential types get harvested fastest: AWS, LLM, or generic SaaS keys?
- Where does the traffic come from (countries, hosting providers / ASNs), and what tooling does it use?
- What do LLM-key thieves actually try to do with a stolen key? The prompts sent to the fake LLM gateway are logged.

## How it works

```
                 push                       harvest                       use
  bait repo ──────────────▶  GitHub  ◀─────────────────  credential bots  ──────────────┐
  (unique creds,            events API                                                │
   one per file)                                                                      ▼
                                                     ┌────────────────────────────────────────────┐
  leakwatch_bait.py ── register(id, sha256, t0) ───▶ │  Collector (Cloudflare Worker + D1)        │
                                                     │   trap hosts: fake SaaS API + LLM gateway  │◀── canarytokens.org
                                                     │   /api/stats, /api/feed (anonymised)       │    webhook (AWS keys)
                                                     └───────────────┬────────────────────────────┘
                                                                     │ polled every 15 s
                                                                     ▼
                                                      Dashboard (GitHub Pages, static)
```

**The trick that makes the data meaningful: attribution.** Every bait repo gets its own credentials, and each credential belongs to exactly one file. Registering a credential stores its SHA-256 hash, its placement and the moment the push finished (`t0`). When a credential is used, we know which leak it came from, and time-to-first-use (TTFU) is `first_use - t0`.

Three kinds of bait, from most to least reliable signal:

| Bait | Where it is planted | How we see it being used |
|---|---|---|
| **AWS canary key** (from [canarytokens.org](https://canarytokens.org)) | `.env` | Real AWS key with no permissions. Every API call (e.g. `sts:GetCallerIdentity`) fires a webhook to the collector. AWS keys are the most harvested secret on GitHub, so this is the headline metric. |
| **LLM API key** + `OPENAI_BASE_URL` pointing at our gateway | `.env` | The gateway imitates an OpenAI-compatible API. `/v1/models` succeeds, so checkers mark the key as valid. Completions return `insufficient_quota` and the prompt is logged. |
| **SaaS key** for a fictional API ("Nimbus") | hardcoded `os.getenv()` fallback in `src/nimbus_client.py` | The only place to test it is our host, so every use reaches us. This mainly catches manual triage. |

Two leak strategies are compared: `head` (secret stays in the repo) and `history` (committed, then removed with a "remove .env, oops" commit).

**Honest expectations:** generic key harvesters usually test a key-shaped string against the *real* provider. A bot that tests our `sk-...` key against the official OpenAI API will never reach us. That is why the AWS canary carries the main metric, and why the LLM bait includes a `base_url`. Report what you actually measure.

## Repository layout

```
collector/   Cloudflare Worker: trap endpoints, canarytoken webhook, stats API (D1/SQLite)
bait/        leakwatch_bait.py: generates and publishes bait repos (stdlib Python)
dashboard/   static live dashboard (GitHub Pages). Open with ?demo to preview with synthetic data.
```

## Setup

Everything runs on free tiers: Cloudflare Workers + D1 on `*.workers.dev` (no domain, no card), GitHub Pages, canarytokens.org. You need Node 18+, Python 3.10+, and a **separate GitHub account** for the bait repos.

### 1. Cloudflare account and workers.dev name

Sign up at dash.cloudflare.com (free). Your account gets one workers.dev subdomain. Pick one that looks like a startup, not your name, e.g. `nimbuscloud`. The collector is deployed as two workers sharing one database:

- **trap** `nimbus-api.<sub>.workers.dev`: the bait API that the leaked code points at
- **stats** `leakwatch-stats.<sub>.workers.dev`: the dashboard API, webhook and admin endpoint

Keeping them on separate workers means nobody poking at the bait API can discover the stats API.

### 2. Deploy the collector (one command)

```bash
cd collector
npx wrangler login                 # or: export CLOUDFLARE_API_TOKEN=... (template "Edit Cloudflare Workers" + Account/D1/Edit)
./setup.sh nimbuscloud
```

`setup.sh` creates the D1 database, applies the schema, deploys both workers, generates and sets the secrets (saved to `collector/.secrets.local`, gitignored), and writes the stats URL into `dashboard/config.js`. It is safe to re-run.

### 3. AWS canary keys (recommended)

On canarytokens.org, create an **AWS keys** token for each bait repo:
- Webhook: the "Canarytoken webhook URL" that `setup.sh` printed
- Memo: a unique id such as `aws-001`. It becomes the token id in LeakWatch.

### 4. Generate and publish a bait repo

```bash
python3 bait/leakwatch_bait.py generate \
  --api-host nimbus-api.<sub>.workers.dev --llm-host nimbus-api.<sub>.workers.dev \
  --strategy history \
  --aws-canary AKIA...:SECRET...:aws-001

export LEAKWATCH_ADMIN_TOKEN=...            # from collector/.secrets.local
gh auth login                               # as the bait account
python3 bait/leakwatch_bait.py publish --name <repo-name> --collector https://leakwatch-stats.<sub>.workers.dev
```

`publish` registers the credentials, pushes the repo, then stamps `t0`. Bait repos and their manifests live in `bait/out/`, which is gitignored and never committed here.

If GitHub push protection blocks the AWS canary key, follow the "allow secret" link it prints. GitHub and AWS notification timing is itself a data point worth recording.

### 5. Dashboard

Commit the `dashboard/config.js` that `setup.sh` wrote and enable GitHub Pages (Settings, Pages, source: GitHub Actions). The included workflow deploys `dashboard/`. To preview the layout locally, open `dashboard/index.html?demo`. Demo numbers are synthetic and labeled as such on the page.

## Local development

```bash
cd collector
printf 'ROLE=all\nADMIN_TOKEN=test-admin\nCANARY_WEBHOOK_SECRET=test-canary\n' > .dev.vars
npm run db:init:local
npm run dev                                  # http://localhost:8787
# dashboard: python3 -m http.server -d ../dashboard 8090, then open http://localhost:8090/?api=http://localhost:8787
```

## Ethics and safety

- **No real access.** Bait credentials are random strings, keys to a service we run, or AWS canary keys with zero permissions. Nothing leaked belongs to a real third party.
- **Passive only.** The collector answers requests and records them. It never scans, contacts or retaliates against the sources it logs.
- **Data minimisation.** Raw secrets are never stored, only SHA-256 hashes. The public dashboard shows aggregates and IPs truncated to /16. Full IPs and request bodies stay in your D1 database: set a retention period, and if you are in the EU, write down your legitimate-interest basis (GDPR Art. 6(1)(f)).
- **Separate identity.** Use a dedicated GitHub account for bait repos. If you share findings about specific abuse infrastructure, report it to the hosting provider's abuse contact rather than publishing raw IPs.

## License

MIT
