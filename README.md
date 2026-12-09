# VeritasMail Fusion

VeritasMail Fusion is a Flask and MongoDB web application for investigating `.eml` email files as structured forensic cases instead of reducing an email to a single unexplained risk number. It extracts signals across message layers, queries live DNS records for every domain mentioned in the email, accounts for shared sending infrastructure and unindexed links, fuses agreeing and conflicting signals using Subjective Logic, and explains every result in clear, everyday language backed by exact line references.

## Why It Exists

Traditional email filters tend to fail in a few specific ways:
* **Unseen links get treated as safe:** If a URL or attachment hash isn't in a blocklist yet, simple scoring or binary voting often treats "not found" as clean, letting brand-new scam links slip through.
* **Shared sending services blur trust:** Legitimate companies and attackers alike use shared cloud and transactional mail platforms. Treating every passing check as unconditional proof can let abused accounts hide behind valid seals, while blindly discounting every cloud-sent email can over-penalize legitimate companies that use their own custom domains and strict policies.
* **Conflicting signals get distorted:** When some signals look normal and others raise red flags, averaging scores or applying older belief math can cancel out real warnings or run into paradoxes under heavy disagreement.
* **Results lack clear proof:** Users often get a bare verdict without knowing which lines, headers, links, or DNS records drove the outcome or how much uncertainty remains.

## How the Investigation Pipeline Works

* **1. Ingestion & Line Indexing (`Block 100`):** Reads an uploaded or pasted `.eml` message, indexes every line (`L0001`, `L0002`, ...), extracts headers, `Received` hops, text/HTML bodies, links (including visible anchor text vs. target URL checks), and attachment SHA-256 hashes, and assigns pointer IDs (`PTR-*`) so findings link back to exact lines.
* **2. Header Forensics, Auth & Live DNS (`Block 200`):**
  * Checks `From`, `Return-Path`, `Reply-To`, and `Message-ID` alignment along with `Received` transit hops.
  * Reads `SPF`, `DKIM`, `DMARC`, and `ARC` results and signing domains.
  * Collects every unique domain across headers, relay hosts, DKIM tags, and links, resolves live `A`, `AAAA`, `PTR`, `MX`, `NS`, `TXT` (`SPF`), `_dmarc`, and DKIM records via `dnspython`, and caches lookups in MongoDB (`dns_cache`).
* **3. Intent & Threat Intel Checks (`Blocks 203`–`204`):** Scans message content for urgency, credential requests, payment/account pressure, impersonation, and deceptive link text, while checking extracted URLs and attachment hashes against stored threat intelligence. Unlisted items stay marked as unindexed (`zero_day_unindexed`) rather than safe.
* **4. Three-Part Opinions & Trust Discounting (`Blocks 401` & `300`):** Turns each signal into a Subjective Logic opinion `(b, d, u)` representing threat belief, safety disbelief, and uncertainty (`b + d + u = 1`). Unseen links and hashes stay locked at pure uncertainty (`u = 1.0`), while passing checks from shared relays are adjusted according to infrastructure profiles, custom-domain `DKIM` alignment, and `DMARC` enforcement—preserving trust for aligned custom-domain senders while shifting unaligned shared-relay trust into uncertainty.
* **5. Belief Fusion & Risk Range (`Blocks 400` & `502`):** Combines agreeing clues through Cumulative Belief Fusion and resolves clashing clues through Weighted Belief Fusion to avoid Zadeh's Paradox, producing a fused opinion, a calibrated threat score, a 95% Beta credible interval (`scipy.stats.beta.ppf`), and an inter-layer conflict measure.
* **6. Gateway Verdicts, Forensic Report & Feedback Loop (`Blocks 500` & `600`):** Evaluates scores, uncertainty, and conflict against policy thresholds to recommend `DELIVER`, `QUARANTINE`, or `BLOCK`, streams stage-by-stage progress live to the browser via Server-Sent Events (SSE), saves full case records in MongoDB, and lets you approve or reject past checks so future runs remember trusted or blocked links and senders.

## Tech Stack

* **Backend & Templating:** Python, Flask, Jinja2
* **Database:** MongoDB (`pymongo`)
* **Analysis & Math:** `dnspython`, `scipy`, `beautifulsoup4`, Python `email`
* **Frontend:** HTML, Tailwind CSS, Vanilla JavaScript (SSE)

## Running Locally

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Start MongoDB and set MONGODB_URI / DB_NAME in .env
python run.py
