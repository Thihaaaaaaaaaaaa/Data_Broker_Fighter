# Exposure Check

A small, free "security defence" web app — the opposite of a people-finder. It helps
*you* check *your own* exposure:

- **Exhibit A — Email Breach Check.** Your email against a public breach index.
- **Exhibit B — Password Exposure Check.** Your password, hashed in your browser
  (k-anonymity, same idea as Have I Been Pwned's password checker) — the real
  password never reaches the server.
- **Exhibit C — Data Broker Directory.** Direct opt-out links for ~12 major
  people-search sites, plus a link generator that opens *their own* public
  search pages pre-filled with a name/location you type — nothing is scraped
  or aggregated server-side.

No accounts, no database, no logging of what anyone searches.

## How it's built

- **Backend:** Flask (`app.py`) — serves the page and proxies two read-only
  calls to [XposedOrNot's](https://xposedornot.com) free, keyless public API.
  Nothing submitted is written to disk or a database; each request is
  handled in memory and forgotten.
- **Frontend:** plain HTML/CSS/JS (`templates/index.html`,
  `static/style.css`, `static/script.js`) — no build step, no framework.
- **Password hashing:** [js-sha3](https://github.com/emn178/js-sha3) via CDN,
  computing a Keccak-512 hash client-side. Only the first 10 hex characters
  of that hash are ever sent anywhere.

## Run it locally

```bash
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Visit `http://127.0.0.1:5000`. Note: the sandbox this was built in couldn't
reach `api.xposedornot.com` to do a live end-to-end request (its outbound
network is restricted to package registries), so the API-parsing logic was
verified with mocked responses that match XposedOrNot's documented JSON
exactly (`test_app.py` — run with `python test_app.py`). **Do one real
search on your own machine before you trust it in front of someone else.**

## Deploy to Render (free)

**Option A — Blueprint (one click, uses `render.yaml`):**

1. Push this folder to a new GitHub repo.
2. In the Render dashboard: **New → Blueprint**, connect the repo.
3. Render reads `render.yaml` and creates the service on the **free** plan
   automatically. Click **Deploy Blueprint**.

**Option B — Manual:**

1. Push this folder to a GitHub repo.
2. Render dashboard: **New → Web Service**, connect the repo.
3. Runtime: **Python 3**. Build command: `pip install -r requirements.txt`.
   Start command: `gunicorn app:app --bind 0.0.0.0:$PORT`.
4. Instance type: **Free**. No environment variables are required — no API
   keys, nothing to configure. Click **Create Web Service**.

Either way, no credit card is required for the free plan as of this writing.

### What "free" actually means here (worth knowing before you rely on it)

- The free web service **spins down after 15 minutes with no traffic** and
  takes about a minute to wake back up on the next request. Fine for a
  personal or portfolio project; not something to put in front of someone
  who needs an instant response.
- Render grants **750 free instance-hours/month** — one always-idle-capable
  service comfortably fits.
- The filesystem is **ephemeral** (wiped on every restart/spin-down) — this
  app never relies on it for anything, by design.
- **XposedOrNot's free API** allows 25 requests/hour and 100/day *per IP*.
  Every visitor to your deployed instance shares your Render service's one
  outbound IP, so those limits are shared across everyone using your site
  at once. `app.py` adds its own conservative in-memory limiter (20
  calls/hour per check type) so one burst doesn't silently exhaust the
  shared budget — but it resets whenever the free instance spins down, and
  it's process-local, so it won't help if you ever scale to >1 instance.
  If this app gets real traffic, look at XposedOrNot's paid tier
  (from $5/month) or Have I Been Pwned's API (from $3.50/month) for a
  higher, dedicated quota.

## Customizing

- **Broker list:** edit the `BROKERS` array near the top of
  `static/script.js`. Opt-out pages move; if a link 404s, search
  `"<company> opt out"` and update the URL.
- **Rate limit numbers:** `MAX_CALLS_PER_WINDOW` and `WINDOW_SECONDS` in
  `app.py`.
- **Colors/type:** CSS custom properties at the top of `static/style.css`
  (`:root { --paper: ...; --stamp-red: ...; }`).

## Why it's built this way (the short version)

A tool that looks up and compiles information about *other* people without
their knowledge is a stalking/doxxing tool no matter how it's framed. This
one is scoped the other direction on purpose: every lookup is something you
run on your own data (your email, your password, your own name for the
broker finder), nothing is stored, and the broker "search" tools open the
brokers' *own* public search pages in your browser rather than scraping
them from a server. If you fork this, keep it pointed that way.
