"""Production Forensic Engine (FIG. 1 - FIG. 5) with Live Multi-Domain DNS Inspection & Streaming Events."""

import hashlib
import re
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import Parser
from urllib.parse import urlparse

import dns.exception
import dns.resolver
import dns.reversename
from bs4 import BeautifulSoup
from pymongo.errors import PyMongoError
from scipy.stats import beta as beta_dist

from config import Config


def _clamp(val, low=0.0, high=1.0):
    return max(low, min(high, float(val)))


def _norm_op(b, d, u, a=0.5):
    b = max(0.0, float(b))
    d = max(0.0, float(d))
    u = max(0.0, float(u))
    total = b + d + u
    if total <= 1e-12:
        return {"b": 0.0, "d": 0.0, "u": 1.0, "a": round(a, 4)}
    return {
        "b": round(b / total, 4),
        "d": round(d / total, 4),
        "u": round(u / total, 4),
        "a": round(a, 4),
    }


def _find_line(indexed_lines, needle, default_idx=1):
    if not needle:
        return default_idx
    low = needle.lower()
    for ln in indexed_lines:
        if low in ln["text"].lower():
            return ln["line_num"]
    return default_idx


def _extract_domain(text):
    m = re.search(r"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", text or "")
    return m.group(1).lower() if m else ""


_TWO_LEVEL_TLDS = {"co.uk", "org.uk", "ac.uk", "co.in", "org.in", "com.au", "net.au", "co.jp", "com.br"}


def _org_domain(domain):
    """Return organizational domain (e.g. email.indiacampus.accenture.com -> accenture.com)."""
    d = (domain or "").lower().strip(".")
    if not d or "." not in d:
        return d
    parts = d.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_LEVEL_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _noop_emit(event_type, payload):
    return None


# ==============================================================================
# BLOCK 100 — Raw .eml Ingestion & Deterministic Artifact Indexing
# ==============================================================================
def block_100_ingest(raw_eml):
    raw_text = raw_eml or ""
    lines = raw_text.splitlines()
    indexed_lines = []
    byte_pos = 0
    for i, text in enumerate(lines, start=1):
        b_len = len(text.encode("utf-8", errors="replace"))
        indexed_lines.append({
            "line_id": f"L{i:04d}",
            "line_num": i,
            "byte_start": byte_pos,
            "byte_end": byte_pos + b_len,
            "text": text,
        })
        byte_pos += b_len + 1

    msg = Parser(policy=policy.default).parsestr(raw_text)

    from_hdr = str(msg.get("From", "") or "")
    return_path = str(msg.get("Return-Path", "") or "")
    reply_to = str(msg.get("Reply-To", "") or "")
    message_id = str(msg.get("Message-ID", "") or "")
    date_hdr = str(msg.get("Date", "") or "")
    subject = str(msg.get("Subject", "") or "")
    auth_results = str(msg.get("Authentication-Results", "") or "")
    arc_auth_results = str(msg.get("ARC-Authentication-Results", "") or "")
    dkim_sigs = [str(v) for v in msg.get_all("DKIM-Signature", [])]
    x_asn = str(msg.get("X-Originating-ASN", "") or "")
    x_ip = str(msg.get("X-Originating-IP", "") or "")
    received_headers = [str(v) for v in msg.get_all("Received", [])]

    plain_parts = []
    html_parts = []
    attachments = []
    urls = []
    anchor_mismatches = []

    if msg.is_multipart():
        for part in msg.walk():
            disp = str(part.get_content_disposition() or "").lower()
            ctype = part.get_content_type()
            fname = part.get_filename()
            if disp == "attachment" or fname:
                payload = part.get_payload(decode=True)
                if payload is None:
                    payload = str(part.get_payload() or "").encode("utf-8", errors="replace")
                sha256 = hashlib.sha256(payload).hexdigest()
                attachments.append({
                    "filename": fname or "attachment.bin",
                    "mime_type": ctype,
                    "size_bytes": len(payload),
                    "sha256": sha256,
                })
            elif ctype == "text/plain":
                try:
                    plain_parts.append(str(part.get_content()))
                except Exception:
                    p = part.get_payload(decode=True)
                    if p:
                        plain_parts.append(p.decode("utf-8", errors="replace"))
            elif ctype == "text/html":
                try:
                    html_parts.append(str(part.get_content()))
                except Exception:
                    p = part.get_payload(decode=True)
                    if p:
                        html_parts.append(p.decode("utf-8", errors="replace"))
    else:
        ctype = msg.get_content_type()
        try:
            content = str(msg.get_content())
        except Exception:
            content = str(msg.get_payload() or "")
        if ctype == "text/html":
            html_parts.append(content)
        else:
            plain_parts.append(content)

    html_clean = []
    for html in html_parts:
        soup = BeautifulSoup(html, "html.parser")
        html_clean.append(soup.get_text(separator=" ", strip=True))
        for a_tag in soup.find_all("a", href=True):
            href = str(a_tag["href"]).strip().rstrip(".,;:!?")
            anchor = a_tag.get_text(strip=True)
            if href.startswith(("http://", "https://")):
                if href not in urls:
                    urls.append(href)
                m = re.search(r"([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", anchor)
                href_dom = urlparse(href).netloc.lower()
                if m and ("http" in anchor.lower() or "." in anchor):
                    claimed = m.group(1).lower()
                    if claimed not in href_dom and href_dom not in claimed:
                        anchor_mismatches.append({
                            "anchor_text": anchor,
                            "actual_href": href,
                            "claimed_domain": claimed,
                            "actual_domain": href_dom,
                            "line_num": _find_line(indexed_lines, href),
                        })

    plain_text = "\n".join(plain_parts)
    html_text = "\n".join(html_clean)
    combined_body = "\n".join(t for t in [plain_text, html_text] if t).strip()

    for u in re.findall(r"https?://[^\s<>\"'\)]+", f"{subject}\n{combined_body}", re.IGNORECASE):
        cleaned = u.rstrip(".,;:!?")
        if cleaned not in urls:
            urls.append(cleaned)

    inline_hashes = [h.lower() for h in re.findall(r"\b[a-fA-F0-9]{64}\b", raw_text)]

    # Deterministic Artifact Pointers
    pointers = {}

    def _add_ptr(pid, category, line_num, snippet):
        pointers[pid] = {
            "pointer_id": pid,
            "category": category,
            "line_id": f"L{line_num:04d}",
            "line_num": line_num,
            "snippet": snippet,
        }

    _add_ptr("PTR-HDR-FROM", "Header", _find_line(indexed_lines, "From:", 1), from_hdr or "(missing)")
    _add_ptr("PTR-HDR-RP", "Header", _find_line(indexed_lines, "Return-Path:", 1), return_path or "(missing)")
    _add_ptr("PTR-HDR-RT", "Header", _find_line(indexed_lines, "Reply-To:", 1), reply_to or "(none)")
    _add_ptr("PTR-HDR-MSGID", "Header", _find_line(indexed_lines, "Message-ID:", 1), message_id or "(missing)")
    _add_ptr("PTR-HDR-SUBJ", "Header", _find_line(indexed_lines, "Subject:", 1), subject or "(none)")

    # Chronological Received hops (oldest/originating first)
    hops = []
    for idx, rcv in enumerate(reversed(received_headers), start=1):
        pid = f"PTR-HOP-{idx:02d}"
        ln = _find_line(indexed_lines, rcv[:30], 1)
        host_m = re.search(r"\bfrom\s+([A-Za-z0-9.-]+\.[A-Za-z]{2,})", rcv, re.IGNORECASE)
        ip_m = re.search(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", rcv)
        hops.append({
            "hop_index": idx,
            "pointer_id": pid,
            "line_num": ln,
            "relay_host": host_m.group(1).lower() if host_m else "",
            "ip": ip_m.group(1) if ip_m else "",
            "raw": rcv,
        })
        _add_ptr(pid, "Received Hop", ln, rcv[:140])

    auth_line = _find_line(indexed_lines, "Authentication-Results", _find_line(indexed_lines, "ARC-Authentication-Results", 1))
    for proto in ("SPF", "DKIM", "DMARC", "ARC"):
        _add_ptr(f"PTR-AUTH-{proto}", "Authentication", auth_line, f"{proto} verification state")

    url_items = []
    for idx, u in enumerate(urls, start=1):
        pid = f"PTR-URL-{idx:02d}"
        ln = _find_line(indexed_lines, u, _find_line(indexed_lines, "Subject:", 1))
        _add_ptr(pid, "URL", ln, u)
        url_items.append({"pointer_id": pid, "url": u, "domain": urlparse(u).netloc.lower(), "line_num": ln})

    hash_items = []
    for idx, att in enumerate(attachments, start=1):
        pid = f"PTR-HASH-{idx:02d}"
        ln = _find_line(indexed_lines, att["filename"], 1)
        _add_ptr(pid, "Attachment SHA-256", ln, f"{att['filename']} ({att['sha256'][:16]}...)")
        hash_items.append({**att, "pointer_id": pid, "line_num": ln})

    seen_hashes = {h["sha256"] for h in hash_items}
    for ih in inline_hashes:
        if ih not in seen_hashes:
            idx = len(hash_items) + 1
            pid = f"PTR-HASH-{idx:02d}"
            ln = _find_line(indexed_lines, ih, 1)
            _add_ptr(pid, "Inline SHA-256", ln, ih)
            hash_items.append({
                "pointer_id": pid,
                "filename": "inline_sha256",
                "mime_type": "text/plain",
                "size_bytes": 0,
                "sha256": ih,
                "line_num": ln,
            })

    # Parse DKIM-Signature d= and s= tags, plus header.d= / header.i= in Authentication-Results
    dkim_domains = []
    seen_dkim = set()
    for sig in dkim_sigs:
        d_m = re.search(r"\bd=([A-Za-z0-9.-]+)", sig)
        s_m = re.search(r"\bs=([A-Za-z0-9.-]+)", sig)
        if d_m:
            dom = d_m.group(1).lower()
            seen_dkim.add(dom)
            dkim_domains.append({"domain": dom, "selector": s_m.group(1) if s_m else "default"})
    for m in re.finditer(r"dkim=pass[^;]*(?:header\.d=|header\.i=@)([A-Za-z0-9.-]+)", f"{auth_results} {arc_auth_results}", re.IGNORECASE):
        dom = m.group(1).lower()
        if dom not in seen_dkim:
            seen_dkim.add(dom)
            dkim_domains.append({"domain": dom, "selector": "default"})

    return {
        "total_lines": len(indexed_lines),
        "indexed_lines": indexed_lines,
        "headers": {
            "from": from_hdr,
            "from_domain": _extract_domain(from_hdr),
            "return_path": return_path,
            "return_path_domain": _extract_domain(return_path),
            "reply_to": reply_to,
            "reply_to_domain": _extract_domain(reply_to),
            "message_id": message_id,
            "message_id_domain": _extract_domain(message_id),
            "date": date_hdr,
            "subject": subject,
            "authentication_results": auth_results,
            "arc_authentication_results": arc_auth_results,
            "dkim_domains": dkim_domains,
            "x_originating_asn": x_asn,
            "x_originating_ip": x_ip,
        },
        "hops": hops,
        "combined_body": combined_body,
        "urls": url_items,
        "attachments": hash_items,
        "anchor_mismatches": anchor_mismatches,
        "pointers": pointers,
    }


# ==============================================================================
# Live Multi-Domain DNS Inspection with MongoDB dns_cache TTL
# ==============================================================================
def _query_dns_live(domain, dkim_selector=None):
    resolver = dns.resolver.Resolver(configure=True)
    resolver.lifetime = Config.DNS_TIMEOUT_SECONDS
    resolver.timeout = Config.DNS_TIMEOUT_SECONDS

    rec = {
        "domain": domain,
        "a": [],
        "aaaa": [],
        "mx": [],
        "ns": [],
        "spf": None,
        "dmarc": None,
        "dkim_txt": None,
        "ptr": [],
        "anomalies": [],
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }

    def _safe_q(qname, rtype):
        try:
            ans = resolver.resolve(qname, rtype)
            return [str(r).strip() for r in ans]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout, Exception):
            return []

    rec["a"] = _safe_q(domain, "A")
    rec["aaaa"] = _safe_q(domain, "AAAA")
    rec["mx"] = _safe_q(domain, "MX")
    rec["ns"] = _safe_q(domain, "NS")

    txts = _safe_q(domain, "TXT")
    for t in txts:
        clean_t = t.strip('"')
        if "v=spf1" in clean_t.lower():
            rec["spf"] = clean_t

    dmarc_txts = _safe_q(f"_dmarc.{domain}", "TXT")
    for t in dmarc_txts:
        clean_t = t.strip('"')
        if "v=dmarc1" in clean_t.lower():
            rec["dmarc"] = clean_t

    if dkim_selector:
        dkim_txts = _safe_q(f"{dkim_selector}._domainkey.{domain}", "TXT")
        if dkim_txts:
            rec["dkim_txt"] = dkim_txts[0].strip('"')

    # PTR on first A record if present
    if rec["a"]:
        try:
            rev = dns.reversename.from_address(rec["a"][0])
            rec["ptr"] = _safe_q(rev, "PTR")
        except Exception:
            pass

    if not rec["a"] and not rec["mx"] and not rec["ns"]:
        rec["anomalies"].append("Domain failed A/MX/NS resolution (NXDOMAIN or unreachable)")
    if not rec["spf"]:
        rec["anomalies"].append("No SPF TXT record published")
    if not rec["dmarc"]:
        rec["anomalies"].append("No DMARC policy record (_dmarc)")

    return rec


def run_live_dns_audit(b100, dns_cache_col=None, emit=_noop_emit):
    """Extract all unique domains from headers, hops, DKIM, and URLs, and inspect via DNS + cache."""
    domain_sources = {}

    def _reg(dom, source_label, line_num, selector=None):
        if not dom or "." not in dom:
            return
        dom = dom.lower().strip(".")
        if dom not in domain_sources:
            domain_sources[dom] = {"sources": set(), "line_num": line_num, "selector": selector}
        domain_sources[dom]["sources"].add(source_label)
        if selector:
            domain_sources[dom]["selector"] = selector

    hdr = b100["headers"]
    _reg(hdr["from_domain"], "From", b100["pointers"]["PTR-HDR-FROM"]["line_num"])
    _reg(hdr["return_path_domain"], "Return-Path", b100["pointers"]["PTR-HDR-RP"]["line_num"])
    _reg(hdr["reply_to_domain"], "Reply-To", b100["pointers"]["PTR-HDR-RT"]["line_num"])
    _reg(hdr["message_id_domain"], "Message-ID", b100["pointers"]["PTR-HDR-MSGID"]["line_num"])

    for dkim in hdr["dkim_domains"]:
        _reg(dkim["domain"], "DKIM", b100["pointers"]["PTR-AUTH-DKIM"]["line_num"], selector=dkim["selector"])

    for hop in b100["hops"]:
        _reg(hop["relay_host"], f"Hop-{hop['hop_index']}", hop["line_num"])

    for u in b100["urls"]:
        host = u["domain"].split(":")[0]
        _reg(host, u["pointer_id"], u["line_num"])

    dns_results = []
    for idx, (dom, meta) in enumerate(domain_sources.items(), start=1):
        pid = f"PTR-DNS-{idx:02d}"
        cache_key = f"{dom}|{meta['selector'] or ''}"
        cached = None
        cache_hit = False

        if dns_cache_col is not None:
            try:
                cached = dns_cache_col.find_one({"cache_key": cache_key})
            except PyMongoError:
                cached = None

        if cached and "result" in cached:
            res = cached["result"]
            cache_hit = True
        else:
            res = _query_dns_live(dom, dkim_selector=meta["selector"])
            if dns_cache_col is not None:
                try:
                    exp = datetime.now(timezone.utc) + timedelta(seconds=Config.DNS_CACHE_TTL_SECONDS)
                    dns_cache_col.update_one(
                        {"cache_key": cache_key},
                        {"$set": {"cache_key": cache_key, "result": res, "expires_at": exp}},
                        upsert=True,
                    )
                except PyMongoError:
                    pass

        entry = {
            "pointer_id": pid,
            "line_num": meta["line_num"],
            "sources": sorted(meta["sources"]),
            "cache_hit": cache_hit,
            **res,
        }
        b100["pointers"][pid] = {
            "pointer_id": pid,
            "category": "Live DNS Audit",
            "line_id": f"L{meta['line_num']:04d}",
            "line_num": meta["line_num"],
            "snippet": f"DNS({dom}): A={len(res['a'])}, MX={len(res['mx'])}, SPF={'yes' if res['spf'] else 'no'}, DMARC={'yes' if res['dmarc'] else 'no'}",
        }
        dns_results.append(entry)
        emit("dns_domain_checked", {
            "pointer_id": pid,
            "domain": dom,
            "cache_hit": cache_hit,
            "anomalies": res["anomalies"],
        })

    return dns_results


# ==============================================================================
# BLOCK 200 — Evidence Extraction & Normalization Engine
# ==============================================================================
def block_200_extract(b100, kb, dns_cache_col=None, emit=_noop_emit):
    emit("stage_start", {"block": "200", "label": "Evidence Extraction & Live Multi-Domain DNS Audit"})
    hdr = b100["headers"]

    # 201: RFC 5321/5322 Header Analysis (organizational domain alignment)
    from_dom = hdr["from_domain"]
    rp_dom = hdr["return_path_domain"]
    rt_dom = hdr["reply_to_domain"]
    from_org = _org_domain(from_dom)
    rp_org = _org_domain(rp_dom)
    rt_org = _org_domain(rt_dom)
    rp_mismatch = bool(from_org and rp_org and from_org != rp_org)
    rt_mismatch = bool(from_org and rt_org and from_org != rt_org)
    msgid_invalid = not bool(hdr["message_id"].strip()) or ("@" not in hdr["message_id"])

    asn_m = re.search(r"\b(AS\d+)\b", f"{hdr['x_originating_asn']} {' '.join(h['raw'] for h in b100['hops'])}", re.IGNORECASE)
    origin_asn = asn_m.group(1).upper() if asn_m else None

    # 202: SPF/DKIM/DMARC/ARC Authentication State
    auth_blob = f"{hdr['authentication_results']} {hdr['arc_authentication_results']}".lower()
    b202 = {}
    for proto in ("spf", "dkim", "dmarc", "arc"):
        m = re.search(rf"\b{proto}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", auth_blob)
        b202[proto] = {
            "state": m.group(1) if m else "none",
            "pointer_id": f"PTR-AUTH-{proto.upper()}",
            "line_num": b100["pointers"][f"PTR-AUTH-{proto.upper()}"]["line_num"],
        }

    # Live Multi-Domain DNS Inspection (run before 203/204 so DMARC policy informs alignment)
    dns_audit = run_live_dns_audit(b100, dns_cache_col=dns_cache_col, emit=emit)

    dmarc_pol_m = re.search(r"dmarc=pass[^;]*\bp=(reject|quarantine|none)\b", auth_blob)
    dmarc_policy = dmarc_pol_m.group(1) if dmarc_pol_m else "none"
    if dmarc_policy == "none":
        for drec in dns_audit:
            if _org_domain(drec["domain"]) == from_org and drec.get("dmarc"):
                pm = re.search(r"\bp=(reject|quarantine|none)\b", drec["dmarc"].lower())
                if pm:
                    dmarc_policy = pm.group(1)
                    break

    ROUTINE_FOOTER_DOMAINS = {"linkedin.com", "twitter.com", "x.com", "facebook.com", "instagram.com", "youtube.com", "glassdoor.com"}
    dkim_pass = b202["dkim"]["state"] == "pass"
    dmarc_pass = b202["dmarc"]["state"] == "pass"
    has_custom_dkim = dkim_pass and any(_org_domain(d["domain"]) == from_org for d in hdr.get("dkim_domains", []))
    rp_aligned = bool(from_org and rp_org and from_org == rp_org)
    has_off_domain_url = any(
        from_org
        and _org_domain(u["domain"].split(":")[0]) != from_org
        and _org_domain(u["domain"].split(":")[0]) not in ROUTINE_FOOTER_DOMAINS
        for u in b100["urls"]
    )

    b201 = {
        "from_domain": from_dom or "unknown",
        "from_org": from_org or "unknown",
        "return_path_domain": rp_dom or "none",
        "reply_to_domain": rt_dom or "none",
        "return_path_mismatch": rp_mismatch,
        "reply_to_mismatch": rt_mismatch,
        "rp_aligned": rp_aligned,
        "has_custom_dkim": has_custom_dkim,
        "dmarc_policy": dmarc_policy,
        "message_id_invalid": msgid_invalid,
        "hop_count": len(b100["hops"]),
        "hops": b100["hops"],
        "origin_asn": origin_asn,
    }

    # 203: Context-Aware Semantic NLP Intent & Keywords
    full_text = f"{hdr['subject']}\n{b100['combined_body']}"
    is_benign_reminder = bool(re.search(r"\b(do not share|never share|security reminder|keep.{0,20}confidential)\b", full_text, re.IGNORECASE))
    is_routine_onboarding = bool(re.search(r"\b(forgot password|login details|to set your password|profile creation|credentials|otp|login|password|account setup|onboarding)\b", full_text, re.IGNORECASE))
    has_coercion_or_wire = bool(re.search(r"\b(wire transfer|remittance|iban|swift|gift card|suspended|locked|within 24 hours)\b", full_text, re.IGNORECASE))
    trusted_first_party_ctx = (
        dmarc_pass
        and b202["spf"]["state"] == "pass"
        and has_custom_dkim
        and not rp_mismatch
        and not has_off_domain_url
        and not b100["anchor_mismatches"]
    )

    nlp_matches = []
    nlp_score = 0.0
    for idx, rule in enumerate(kb.get("nlp_rules", []), start=1):
        pat = rule.get("pattern", "")
        if not pat:
            continue
        found = re.findall(pat, full_text, re.IGNORECASE)
        if found:
            w = float(rule.get("weight", 0.25))
            # Down-weight routine onboarding/security-reminder words on verified, aligned 1st-party domain
            if trusted_first_party_ctx and (is_benign_reminder or is_routine_onboarding) and not has_coercion_or_wire:
                w = round(w * 0.15, 3)
            nlp_score += w
            sample = str(found[0])
            ln = _find_line(b100["indexed_lines"], sample, b100["pointers"]["PTR-HDR-SUBJ"]["line_num"])
            pid = f"PTR-NLP-{idx:02d}"
            b100["pointers"][pid] = {
                "pointer_id": pid,
                "category": "NLP Intent",
                "line_id": f"L{ln:04d}",
                "line_num": ln,
                "snippet": f"{rule.get('category')}: {', '.join(sorted(set(str(x).lower() for x in found)))}",
            }
            nlp_matches.append({
                "pointer_id": pid,
                "line_num": ln,
                "category": rule.get("category", "Suspicious Intent"),
                "weight": w,
                "matched_terms": sorted(set(str(x).lower() for x in found)),
            })

    for idx, mm in enumerate(b100["anchor_mismatches"], start=1):
        nlp_score += 0.35
        pid = f"PTR-NLP-ANCHOR-{idx:02d}"
        b100["pointers"][pid] = {
            "pointer_id": pid,
            "category": "Deceptive Link Mismatch",
            "line_id": f"L{mm['line_num']:04d}",
            "line_num": mm["line_num"],
            "snippet": f"Anchor '{mm['claimed_domain']}' -> '{mm['actual_domain']}'",
        }
        nlp_matches.append({
            "pointer_id": pid,
            "line_num": mm["line_num"],
            "category": "Deceptive Link Anchor Mismatch",
            "weight": 0.35,
            "matched_terms": [f"{mm['claimed_domain']} -> {mm['actual_domain']}"],
        })

    b203 = {
        "s_nlp": round(_clamp(nlp_score, 0.0, 0.96), 4),
        "matches": nlp_matches,
    }

    # 204: Threat Intelligence (TI) Feed Lookup (with 1st-party domain awareness)
    ti_map = {item["indicator"].lower(): item for item in kb.get("threat_intel", [])}
    ti_url_results = []
    for u in b100["urls"]:
        host = u["domain"].split(":")[0]
        url_org = _org_domain(host)
        hit = ti_map.get(u["url"].lower()) or ti_map.get(host)
        if hit:
            status = hit.get("verdict", "malicious")
            src = hit.get("source", "TI Feed")
        elif dmarc_pass and has_custom_dkim and from_org and url_org == from_org:
            status = "first_party_verified"
            src = f"Sender's Verified Domain ({from_org})"
        elif dmarc_pass and has_custom_dkim and url_org in ROUTINE_FOOTER_DOMAINS:
            status = "routine_footer_link"
            src = f"Routine Social/Footer Domain ({url_org})"
        else:
            status = "zero_day_unindexed"
            src = "Not Found (Zero-Day)"

        ti_url_results.append({
            "pointer_id": u["pointer_id"],
            "line_num": u["line_num"],
            "indicator": u["url"],
            "domain": host,
            "status": status,
            "source": src,
        })

    ti_hash_results = []
    for att in b100["attachments"]:
        hit = ti_map.get(att["sha256"].lower())
        ti_hash_results.append({
            "pointer_id": att["pointer_id"],
            "line_num": att["line_num"],
            "filename": att["filename"],
            "indicator": att["sha256"],
            "status": hit.get("verdict", "malicious") if hit else "zero_day_unindexed",
            "source": hit.get("source", "TI Feed") if hit else "Not Found (Zero-Day)",
        })

    b204 = {"urls": ti_url_results, "hashes": ti_hash_results}

    return {
        "block_201": b201,
        "block_202": b202,
        "block_203": b203,
        "block_204": b204,
        "dns_audit": dns_audit,
    }


# ==============================================================================
# BLOCK 401 (Stage 2, FIG. 2) — Asymmetric Opinion Formation OP(b, d, u)
# ==============================================================================
def block_401_form_opinions(b200, emit=_noop_emit):
    emit("stage_start", {"block": "401", "label": "Asymmetric Opinion Formation OP(b, d, u)"})
    opinions = []

    # Type A (201a): SPF, DKIM, DMARC, ARC
    for proto in ("spf", "dkim", "dmarc", "arc"):
        st_info = b200["block_202"][proto]
        st = st_info["state"]
        if st == "pass":
            op = _norm_op(b=0.0, d=0.80, u=0.20)
            op_type = "Type A (201a Pass -> d > 0, b = 0)"
        elif st in ("fail", "softfail", "permerror"):
            op = _norm_op(b=0.75, d=0.0, u=0.25)
            op_type = "Type A (201a Fail -> b > 0, d = 0)"
        else:
            op = _norm_op(b=0.0, d=0.0, u=1.0)
            op_type = "Type A (201a None/Missing -> u = 1.0)"

        entry = {
            "source_id": f"OP_{proto.upper()}",
            "label": f"{proto.upper()}={st}",
            "layer": "202 Auth",
            "opinion_type": op_type,
            "pointer_id": st_info["pointer_id"],
            "line_num": st_info["line_num"],
            "opinion": op,
            "is_threat_signal": op["b"] > 0,
            "is_zero_day": False,
        }
        opinions.append(entry)
        emit("opinion_formed", {"source_id": entry["source_id"], "opinion": op, "pointer_id": entry["pointer_id"]})

    # Header alignment anomaly (201)
    b201 = b200["block_201"]
    if b201["return_path_mismatch"] or b201["reply_to_mismatch"]:
        op = _norm_op(b=0.65, d=0.0, u=0.35)
        entry = {
            "source_id": "OP_HDR_ALIGN",
            "label": "From vs Return-Path/Reply-To Mismatch",
            "layer": "201 Header",
            "opinion_type": "Type A/B1 (201 Alignment Failure -> b > 0)",
            "pointer_id": "PTR-HDR-RP",
            "line_num": 1,
            "opinion": op,
            "is_threat_signal": True,
            "is_zero_day": False,
        }
        opinions.append(entry)
        emit("opinion_formed", {"source_id": entry["source_id"], "opinion": op, "pointer_id": entry["pointer_id"]})

    # Type B (203a): Semantic NLP
    s_nlp = b200["block_203"]["s_nlp"]
    nlp_ptr = b200["block_203"]["matches"][0]["pointer_id"] if b200["block_203"]["matches"] else "PTR-HDR-SUBJ"
    nlp_ln = b200["block_203"]["matches"][0]["line_num"] if b200["block_203"]["matches"] else 1
    if s_nlp >= 0.15:
        b_val = _clamp(s_nlp, 0.25, 0.96)
        nlp_op = _norm_op(b=b_val, d=0.0, u=1.0 - b_val)
        nlp_type = f"Type B1 (203a NLP Intent s={s_nlp:.2f} -> b > 0)"
        thr = True
    elif s_nlp > 0.0:
        # Mild / benign reminder wording on verified domain
        nlp_op = _norm_op(b=0.0, d=0.45, u=0.55)
        nlp_type = f"Benign Context / Reminder (s={s_nlp:.2f} -> d = 0.45, b = 0)"
        thr = False
    else:
        nlp_op = _norm_op(b=0.0, d=0.60, u=0.40)
        nlp_type = "Type A-like Benign NLP (d > 0, b = 0)"
        thr = False

    nlp_entry = {
        "source_id": "OP_NLP",
        "label": f"Semantic NLP (s={s_nlp:.2f})",
        "layer": "203 NLP",
        "opinion_type": nlp_type,
        "pointer_id": nlp_ptr,
        "line_num": nlp_ln,
        "opinion": nlp_op,
        "is_threat_signal": thr,
        "is_zero_day": False,
    }
    opinions.append(nlp_entry)
    emit("opinion_formed", {"source_id": "OP_NLP", "opinion": nlp_op, "pointer_id": nlp_ptr})

    # Type B (204a / 204b): Threat Intelligence URLs & Hashes
    for item in b200["block_204"]["urls"] + b200["block_204"]["hashes"]:
        st = item["status"]
        if st == "malicious":
            op = _norm_op(b=0.95, d=0.0, u=0.05)
            t_lbl = (
                "Previously flagged as unsafe by you — matched your blocked list."
                if item.get("source") == "analyst_rejected"
                else "Type B1 (204a Malicious TI Hit -> b = 0.95)"
            )
            zd = False
            thr = True
        elif st == "benign_verified":
            op = _norm_op(b=0.0, d=0.85, u=0.15)
            t_lbl = "Previously approved by you — recognized as a trusted link/file."
            zd = False
            thr = False
        elif st == "known_safe":
            op = _norm_op(b=0.0, d=0.80, u=0.20)
            t_lbl = "Type A (204 Verified Known-Safe TI -> d = 0.80)"
            zd = False
            thr = False
        elif st in ("first_party_verified", "routine_footer_link"):
            op = _norm_op(b=0.0, d=0.35, u=0.65)
            t_lbl = (
                "First-Party Verified Domain Link -> OP(0.00, 0.35, 0.65)"
                if st == "first_party_verified"
                else "Routine Footer/Social Link -> OP(0.00, 0.35, 0.65)"
            )
            zd = False
            thr = False
        else:
            op = _norm_op(b=0.0, d=0.0, u=1.0)
            t_lbl = "Type B2 (204b Zero-Day Unindexed -> u = 1.0, b = 0, d = 0)"
            zd = True
            thr = False

        ti_entry = {
            "source_id": f"OP_{item['pointer_id']}",
            "label": f"TI: {item['indicator'][:40]}",
            "layer": "204 TI",
            "opinion_type": t_lbl,
            "pointer_id": item["pointer_id"],
            "line_num": item["line_num"],
            "opinion": op,
            "is_threat_signal": thr,
            "is_zero_day": zd,
        }
        opinions.append(ti_entry)
        emit("opinion_formed", {"source_id": ti_entry["source_id"], "opinion": op, "pointer_id": ti_entry["pointer_id"]})

    # DNS Anomaly Signal only if organizational domain or external link domain fails resolution
    from_org = b201.get("from_org", "")
    bad_dns = [
        d for d in b200["dns_audit"]
        if any("NXDOMAIN" in a for a in d["anomalies"])
        and (_org_domain(d["domain"]) != from_org or d["domain"] == from_org)
    ]
    if bad_dns:
        d0 = bad_dns[0]
        dns_op = _norm_op(b=0.55, d=0.0, u=0.45)
        opinions.append({
            "source_id": "OP_DNS_ANOMALY",
            "label": f"DNS Resolution Failure ({d0['domain']})",
            "layer": "201/DNS",
            "opinion_type": "Type B1 (Unresolvable Domain -> b > 0)",
            "pointer_id": d0["pointer_id"],
            "line_num": d0["line_num"],
            "opinion": dns_op,
            "is_threat_signal": True,
            "is_zero_day": False,
        })

    return opinions


# ==============================================================================
# BLOCK 300 (FIG. 3) — Context-Sensitive Trust Discounting OP'(b', d', u')
# ==============================================================================
def block_300_discount(b100, b200, opinions, kb, emit=_noop_emit):
    emit("stage_start", {"block": "300", "label": "Context-Sensitive Trust Discounting & Zero-Day Lock"})
    profiles = kb.get("infra_profiles", [])
    origin_asn = b200["block_201"]["origin_asn"]
    from_dom = b200["block_201"]["from_domain"].lower()
    rp_dom = b200["block_201"]["return_path_domain"].lower()
    dkim_doms = [d["domain"].lower() for d in b100["headers"].get("dkim_domains", [])]
    # Strictly use the outbound `from <host>` relay from Received hops, never `by mx.google.com`
    hop_from_hosts = [h["relay_host"].lower() for h in b100["hops"] if h.get("relay_host")]

    def _sig_matches_host(sig, host):
        s = sig.lower().strip(".")
        h = host.lower().strip(".")
        if not s or not h:
            return False
        # Avoid matching inbound MX servers like mx.google.com
        if h.startswith("mx."):
            return False
        return h == s or h.endswith("." + s) or (s in h and "mx." not in h)

    matched = None
    matched_via = ""
    # Priority 1: Check explicit analyst-approved sender profiles first
    for prof in profiles:
        if prof.get("asn") == "VERIFIED" or prof.get("provider", "").startswith("Approved Sender"):
            for sig in prof.get("relay_signatures", []):
                if from_dom and _sig_matches_host(sig, from_dom):
                    matched = prof
                    matched_via = f"Approved Sender: {from_dom}"
                    break
        if matched:
            break

    # Priority 2: Standard ASN / sending relay matching
    if not matched:
        for prof in profiles:
            if origin_asn and prof.get("asn", "").upper() == origin_asn:
                matched = prof
                matched_via = f"ASN {origin_asn}"
                break
            for sig in prof.get("relay_signatures", []):
                if rp_dom and _sig_matches_host(sig, rp_dom):
                    matched = prof
                    matched_via = f"Return-Path: {rp_dom}"
                    break
                for dd in dkim_doms:
                    if _sig_matches_host(sig, dd):
                        matched = prof
                        matched_via = f"DKIM d={dd}"
                        break
                if matched:
                    break
                for hh in hop_from_hosts:
                    if _sig_matches_host(sig, hh):
                        matched = prof
                        matched_via = f"Received from: {hh}"
                        break
                if matched:
                    break
            if matched:
                break

    is_shared_relay = False
    tenant_alignment_mode = "private"
    b201 = b200["block_201"]
    dmarc_pass = b200["block_202"]["dmarc"]["state"] == "pass"
    has_custom_dkim = b201.get("has_custom_dkim", False)
    rp_aligned = b201.get("rp_aligned", False)
    dmarc_policy = b201.get("dmarc_policy", "none")

    if matched:
        origin_status = "RESOLVED"
        tenant_type = matched.get("tenant_type", "private")
        is_shared_relay = tenant_type in ("shared_saas", "shared_transactional_relay")
        provider_name = matched.get("provider", "Unknown")
        resolved_asn = origin_asn or matched.get("asn", "KB_MATCHED")
        base_gamma = float(matched.get("discount_gamma", 0.0))
        mismatch = b201["return_path_mismatch"]

        if is_shared_relay and has_custom_dkim and rp_aligned and dmarc_pass:
            # Case A: Tenant-Aligned Custom Domain on Cloud Relay (light discount 0.15 - 0.25)
            tenant_alignment_mode = "tenant_aligned_custom_domain"
            gamma_eff = 0.15 if dmarc_policy in ("reject", "quarantine") else 0.25
        elif is_shared_relay:
            # Case B: Unaligned / Shared-Domain Relay (heavy discount 0.75 - 0.90)
            tenant_alignment_mode = "unaligned_shared_relay"
            gamma_eff = _clamp(base_gamma + (0.15 if mismatch else 0.0), 0.75, 0.90)
        else:
            tenant_alignment_mode = "private"
            gamma_eff = 0.0
    else:
        origin_status = "UNRESOLVED_ORIGIN"
        tenant_type = "unresolved"
        tenant_alignment_mode = "unresolved"
        provider_name = "UNRESOLVED_ORIGIN (Not in Knowledge Base)"
        resolved_asn = origin_asn or "UNRESOLVED"
        matched_via = "No KB match in sending path"
        gamma_eff = 0.0

    discounted = []
    audit_log = []

    for item in opinions:
        op = dict(item["opinion"])
        new_op = dict(op)
        rule_note = "Path C (301a_1): Private/Passthrough — No discount"

        if item["layer"] == "202 Auth" and is_shared_relay and op["d"] > 0.0:
            old_d = op["d"]
            new_d = round(old_d * (1.0 - gamma_eff), 4)
            shifted_u = round(old_d - new_d, 4)
            new_u = round(op["u"] + shifted_u, 4)
            new_op = _norm_op(op["b"], new_d, new_u, op["a"])
            align_note = f" + From({from_dom})!=Return-Path({rp_dom})" if b200["block_201"]["return_path_mismatch"] else ""
            rule_note = (
                f"Path D (301a_2): {provider_name} [{matched_via}{align_note}], gamma_eff={gamma_eff:.2f} -> "
                f"301b d: {old_d:.2f}->{new_op['d']:.2f}, 301c u: {op['u']:.2f}->{new_op['u']:.2f}"
            )
            audit_log.append({
                "block": "301b/301c",
                "source_id": item["source_id"],
                "pointer_id": item["pointer_id"],
                "d_before": old_d,
                "d_after": new_op["d"],
                "u_before": op["u"],
                "u_after": new_op["u"],
                "detail": rule_note,
            })
            emit("discount_applied", {"source_id": item["source_id"], "d_before": old_d, "d_after": new_op["d"], "u_after": new_op["u"]})
        elif item["is_zero_day"]:
            new_op = _norm_op(0.0, 0.0, 1.0, op["a"])
            rule_note = f"302c Zero-Day Lock: OP'(0.00, 0.00, 1.00) locked for {item['pointer_id']}"
            audit_log.append({
                "block": "302c",
                "source_id": item["source_id"],
                "pointer_id": item["pointer_id"],
                "d_before": op["d"],
                "d_after": 0.0,
                "u_before": op["u"],
                "u_after": 1.0,
                "detail": rule_note,
            })
            emit("discount_applied", {"source_id": item["source_id"], "zero_day_locked": True})
        elif origin_status == "UNRESOLVED_ORIGIN" and item["layer"] == "202 Auth" and op["d"] > 0.0:
            rule_note = "UNRESOLVED_ORIGIN: Sending relay not in Knowledge Base (use Add to KB)"

        rel_w = round(1.0 - new_op["u"], 4)
        if item["is_threat_signal"] and rel_w < 0.30:
            rel_w = 0.30

        discounted.append({
            **item,
            "discounted_opinion": new_op,
            "reliability_weight": rel_w,
            "discount_note": rule_note,
        })

    is_analyst_approved_sender = bool(matched and (matched.get("asn") == "VERIFIED" or matched.get("provider", "").startswith("Approved Sender")))

    return {
        "origin_status": origin_status,
        "origin_asn": resolved_asn,
        "tenant_type": tenant_type,
        "tenant_alignment_mode": tenant_alignment_mode,
        "is_analyst_approved_sender": is_analyst_approved_sender,
        "provider": provider_name,
        "matched_via": matched_via,
        "gamma_eff": round(gamma_eff, 4),
        "opinions": discounted,
        "audit_log": audit_log,
    }


# ==============================================================================
# BLOCK 400 (FIG. 4) — Subjective Logic Belief Fusion Engine
# ==============================================================================
def _cbf_pair(op1, op2):
    b1, d1, u1, a1 = op1["b"], op1["d"], op1["u"], op1["a"]
    b2, d2, u2, a2 = op2["b"], op2["d"], op2["u"], op2["a"]
    kappa = u1 + u2 - u1 * u2
    if kappa <= 1e-9:
        return _norm_op(0.5 * (b1 + b2), 0.5 * (d1 + d2), 0.0, 0.5 * (a1 + a2))
    return _norm_op(
        (b1 * u2 + b2 * u1) / kappa,
        (d1 * u2 + d2 * u1) / kappa,
        (u1 * u2) / kappa,
        0.5 * (a1 + a2),
    )


def _wbf_pair(op1, op2):
    b1, d1, u1, a1 = op1["b"], op1["d"], op1["u"], op1["a"]
    b2, d2, u2, a2 = op2["b"], op2["d"], op2["u"], op2["a"]
    if u1 >= 0.9999 and u2 >= 0.9999:
        return _norm_op(0.0, 0.0, 1.0, 0.5 * (a1 + a2))
    kappa = u1 + u2 - 2.0 * u1 * u2
    if kappa <= 1e-9:
        return _norm_op(0.5 * (b1 + b2), 0.5 * (d1 + d2), 0.0, 0.5 * (a1 + a2))
    c1, c2 = 1.0 - u1, 1.0 - u2
    return _norm_op(
        (b1 * c1 * u2 + b2 * c2 * u1) / kappa,
        (d1 * c1 * u2 + d2 * c2 * u1) / kappa,
        ((c1 + c2) * u1 * u2) / kappa,
        0.5 * (a1 + a2),
    )


def block_400_fuse(b300, emit=_noop_emit):
    emit("stage_start", {"block": "400", "label": "Subjective Logic Belief Fusion (CBF & WBF)"})
    items = b300["opinions"]
    ops = [x["discounted_opinion"] for x in items]

    # 401a / 401b Partition
    corroborating_threat = [x["source_id"] for x in items if x["discounted_opinion"]["b"] > 0.15]
    corroborating_safe = [x["source_id"] for x in items if x["discounted_opinion"]["d"] > 0.15]
    zero_day_locked = [x["source_id"] for x in items if x["is_zero_day"]]

    pairwise_conflicts = []
    for i in range(len(ops)):
        for j in range(i + 1, len(ops)):
            pairwise_conflicts.append(ops[i]["b"] * ops[j]["d"] + ops[i]["d"] * ops[j]["b"])

    conflict_metric = round(max(pairwise_conflicts) if pairwise_conflicts else 0.0, 4)
    dst_k = round(min(0.999, sum(pairwise_conflicts)), 4)

    cbf_op = ops[0]
    wbf_op = ops[0]
    for nxt in ops[1:]:
        cbf_op = _cbf_pair(cbf_op, nxt)
        wbf_op = _wbf_pair(wbf_op, nxt)

    if conflict_metric > 0.05:
        selected_operator = "402b Weighted Belief Fusion (WBF)"
        op_final = wbf_op
    else:
        selected_operator = "402a Cumulative Belief Fusion (CBF)"
        op_final = cbf_op

    # 403b Calibrated Threat Score p & Beta Credible Interval
    a = op_final["a"]
    p = round(_clamp(op_final["b"] + a * op_final["u"]), 4)
    u_eff = max(op_final["u"], 0.02)
    alpha_p = (2.0 * op_final["b"]) / u_eff + 2.0 * a
    beta_p = (2.0 * op_final["d"]) / u_eff + 2.0 * (1.0 - a)
    ci_low, ci_high = beta_dist.ppf([0.025, 0.975], alpha_p, beta_p)
    ci_low = round(_clamp(float(ci_low)), 4)
    ci_high = round(_clamp(float(ci_high)), 4)

    res = {
        "partition": {
            "corroborating_threat": corroborating_threat,
            "corroborating_safe": corroborating_safe,
            "zero_day_locked": zero_day_locked,
            "has_conflict": bool(corroborating_threat and corroborating_safe),
        },
        "conflict_metric": conflict_metric,
        "classical_dst_k": dst_k,
        "zadeh_note": (
            f"Classical Dempster-Shafer conflict K={dst_k:.3f} would distort normalization (Zadeh's Paradox); "
            f"WBF resolves layers proportionally to context-adjusted certainty (1 - u')."
            if dst_k > 0.10 else "Low inter-layer conflict; CBF and WBF agree."
        ),
        "selected_operator": selected_operator,
        "cbf_opinion": cbf_op,
        "wbf_opinion": wbf_op,
        "op_final": op_final,
        "threat_score_p": p,
        "beta_params": {"alpha": round(alpha_p, 3), "beta": round(beta_p, 3)},
        "credible_interval": {
            "low": ci_low,
            "high": ci_high,
            "half_width": round((ci_high - ci_low) / 2.0, 4),
        },
    }
    emit("fusion_complete", {"op_final": op_final, "threat_score_p": p, "selected_operator": selected_operator})
    return res


# ==============================================================================
# BLOCK 500 (FIG. 5) — Calibrated Threat Score & Provenance Forensic Report
# ==============================================================================
def block_500_report(b100, b200, b300, b400, kb, emit=_noop_emit):
    emit("stage_start", {"block": "500", "label": "Gateway Decision & Provenance Forensic Report"})
    pol = kb.get("policies", {})
    q_th = float(pol.get("quarantine_threshold", 0.35))
    b_th = float(pol.get("block_threshold", 0.70))
    u_th = float(pol.get("high_uncertainty_threshold", 0.45))

    p = b400["threat_score_p"]
    u = b400["op_final"]["u"]
    conflict = b400["conflict_metric"]
    has_zd = bool(b400["partition"]["zero_day_locked"])

    b201 = b200["block_201"]
    b202 = b200["block_202"]
    b203 = b200["block_203"]
    b204 = b200["block_204"]

    all_ti = b204["urls"] + b204["hashes"]
    any_malicious_ti = any(t["status"] == "malicious" for t in all_ti)
    any_analyst_approved_ti = any(t["status"] == "benign_verified" for t in all_ti)
    all_ti_safe_or_approved = (
        len(all_ti) > 0
        and all(t["status"] in ("benign_verified", "known_safe", "first_party_verified", "routine_footer_link") for t in all_ti)
        and any_analyst_approved_ti
    )
    analyst_trusted_case = (
        (all_ti_safe_or_approved or b300.get("is_analyst_approved_sender", False))
        and not any_malicious_ti
        and not b100["anchor_mismatches"]
        and b203["s_nlp"] < 0.40
    )
    dmarc_enforced_pass = (b202["dmarc"]["state"] == "pass" and b201.get("dmarc_policy") in ("reject", "quarantine"))
    trusted_aligned_sender = (
        dmarc_enforced_pass
        and b201.get("has_custom_dkim", False)
        and b202["spf"]["state"] == "pass"
        and b201.get("rp_aligned", False)
        and not any_malicious_ti
        and not b100["anchor_mismatches"]
        and b203["s_nlp"] < 0.40
    )

    if any_malicious_ti and any(t.get("source") == "analyst_rejected" for t in all_ti if t["status"] == "malicious"):
        action = "BLOCK / DROP"
        friendly_action = "Block / Do Not Trust"
        action_code = "501b_3"
        badge = "block"
        rationale = "Previously flagged as unsafe by you — this email contains a link or file on your blocked list."
    elif p >= b_th and u < u_th and not trusted_aligned_sender and not analyst_trusted_case:
        action = "BLOCK / DROP"
        friendly_action = "Block / Do Not Trust"
        action_code = "501b_3"
        badge = "block"
        rationale = "Strong warning signs point to a scam or unsafe email, so it should be blocked."
    elif (p >= q_th or u >= u_th or has_zd or conflict >= 0.15) and not (trusted_aligned_sender and p < 0.20) and not analyst_trusted_case:
        action = "QUARANTINE / HOLD FOR REVIEW"
        friendly_action = "Hold for Closer Look"
        action_code = "501b_2"
        badge = "quarantine"
        reasons = []
        if p >= q_th:
            reasons.append("the overall risk score is high enough to warrant caution")
        if has_zd:
            reasons.append("it includes a brand-new link or file we have never seen before")
        if u >= u_th:
            reasons.append("there isn't enough clear proof yet to call it safe")
        if conflict >= 0.15:
            reasons.append("some clues look normal while other clues raise a flag")
        rationale = "We recommend holding this email for a closer look because " + ", and ".join(reasons) + "."
    else:
        action = "DELIVER"
        friendly_action = "Safe to Deliver"
        action_code = "501b_1"
        badge = "deliver"
        if analyst_trusted_case:
            rationale = "Previously approved by you — we recognized the trusted links or sender you approved, and found no new warning signs, so it's safe to deliver."
        else:
            rationale = "The sender's security stamps matched and checked out, and there were no bad links or pushy tricks, so it's safe to deliver."

    risk_100 = round(p * 100)
    if risk_100 >= 70:
        risk_label = "High Risk — Likely Unsafe"
    elif risk_100 >= 35:
        risk_label = "Medium-High Risk — Worth Checking Carefully"
    else:
        risk_label = "Low Risk — Looks Normal"

    ci_low_pct = round(b400["credible_interval"]["low"] * 100)
    ci_high_pct = round(b400["credible_interval"]["high"] * 100)
    spread_pct = ci_high_pct - ci_low_pct
    if spread_pct >= 35:
        range_note = "a wide range because some details aren't clear yet."
    else:
        range_note = "a fairly narrow range because the clues are consistent."
    likely_range_text = (
        f"Based on the clues we have, the real risk likely falls somewhere between "
        f"{ci_low_pct}% and {ci_high_pct}% — {range_note}"
    )

    if conflict >= 0.15:
        mixed_clues_text = (
            "Some clues look normal while other clues raise a flag, so we weigh the stronger "
            "warning signs more carefully instead of letting them cancel each other out."
        )
    else:
        mixed_clues_text = "Most of the clues point in the same direction, with very little disagreement."

    b201 = b200["block_201"]
    b202 = b200["block_202"]
    b203 = b200["block_203"]
    b204 = b200["block_204"]

    if b201["return_path_mismatch"] or b201["reply_to_mismatch"]:
        hdr_found = (
            f"The email says it is from {b201['from_domain']}, but the behind-the-scenes return address "
            f"is {b201['return_path_domain']}."
        )
        hdr_tone = "warn"
    else:
        hdr_found = f"The sender address ({b201['from_domain']}) and return address match."
        hdr_tone = "ok"

    passed_seals = [k.upper() for k, v in b202.items() if v["state"] == "pass"]
    failed_seals = [k.upper() for k, v in b202.items() if v["state"] in ("fail", "softfail", "permerror")]
    if failed_seals:
        auth_found = f"The email failed sender verification checks ({', '.join(failed_seals)})."
        auth_tone = "bad"
    elif passed_seals:
        auth_found = f"The email passed basic sender verification checks ({', '.join(passed_seals)})."
        auth_tone = "ok"
    else:
        auth_found = "No sender verification stamps were found on this email."
        auth_tone = "warn"

    if b203["matches"]:
        cats = ", ".join(m["category"] for m in b203["matches"])
        nlp_found = f"The wording triggered {len(b203['matches'])} warning pattern(s): {cats}."
        nlp_tone = "bad"
    else:
        nlp_found = "The subject and message body read like normal, everyday text without pressure tactics."
        nlp_tone = "ok"

    all_ti = b204["urls"] + b204["hashes"]
    bad_ti = [t for t in all_ti if t["status"] == "malicious"]
    zd_ti = [t for t in all_ti if t["status"] == "zero_day_unindexed"]
    bv_ti = [t for t in all_ti if t["status"] == "benign_verified"]
    fp_ti = [t for t in all_ti if t["status"] in ("first_party_verified", "routine_footer_link")]
    if bad_ti:
        ti_found = (
            f"Found {len(bad_ti)} link or file previously flagged as unsafe by you."
            if any(t.get("source") == "analyst_rejected" for t in bad_ti)
            else f"Found {len(bad_ti)} link or file that is already on a known scam/malware list."
        )
        ti_tone = "bad"
    elif zd_ti:
        ti_found = f"Found {len(zd_ti)} brand-new link or file that we have never seen before."
        ti_tone = "warn"
    elif bv_ti:
        ti_found = "Previously approved by you — recognized as a trusted link/file."
        ti_tone = "ok"
    elif fp_ti:
        ti_found = "Link wasn't in our list yet, but it goes directly to the sender's own verified website."
        ti_tone = "ok"
    elif all_ti:
        ti_found = "All links and files matched our known-safe list."
        ti_tone = "ok"
    else:
        ti_found = "There were no external web links or file attachments in this email."
        ti_tone = "ok"

    if b300.get("tenant_alignment_mode") == "tenant_aligned_custom_domain":
        infra_found = (
            f"Sent via {b300['provider']}, but verified with {b201['from_org']}'s own domain signature "
            f"— so we kept most of our trust in the sender."
        )
        infra_why = (
            "Even though it traveled through a shared sending service, an outsider cannot forge "
            "the company's own private signature and strict domain policy."
        )
        infra_tone = "ok"
    elif b300["origin_status"] == "RESOLVED" and b300["tenant_type"] in ("shared_saas", "shared_transactional_relay"):
        infra_found = f"This email was sent through a shared email-sending service ({b300['provider']})."
        infra_why = (
            "Anyone can sign up for a shared sending service, so a passing sender check doesn't "
            "automatically prove the person behind it is trustworthy. We lowered how much we trust those passes."
        )
        infra_tone = "warn"
    elif b300["origin_status"] == "RESOLVED":
        infra_found = f"This email came from a dedicated private mail server ({b300['provider']})."
        infra_why = "Dedicated company mail servers are harder for outsiders to abuse, so we kept full trust in its sender checks."
        infra_tone = "ok"
    else:
        infra_found = "We don't recognize the sending server in our saved list yet."
        infra_why = "Because the sending service isn't in our list, we didn't assume it's a trusted private server or a shared service."
        infra_tone = "warn"

    plain_stages = [
        {
            "title": "1. Who Sent It & Return Address",
            "tone": hdr_tone,
            "what_checked": "We compared the 'From' address you see with the hidden 'Return' address used by mail servers.",
            "what_found": hdr_found,
            "why_matters": "Scammers often put a familiar name in the 'From' box while replies or bounces go somewhere else.",
        },
        {
            "title": "2. Sender Verification Stamps",
            "tone": auth_tone,
            "what_checked": "We checked the digital security stamps that mail servers add to prove an email wasn't forged.",
            "what_found": auth_found,
            "why_matters": "Failed stamps mean someone may be faking the sender's address. Passing stamps are helpful, unless they came from a shared service.",
        },
        {
            "title": "3. Shared Sending Service Check",
            "tone": infra_tone,
            "what_checked": "We checked whether this email came from a private company server or a shared bulk-sending service.",
            "what_found": infra_found,
            "why_matters": infra_why,
        },
        {
            "title": "4. Message Wording & Tone",
            "tone": nlp_tone,
            "what_checked": "We read the subject and message for urgent demands, password requests, or payment pressure.",
            "what_found": nlp_found,
            "why_matters": "Phishing emails often try to rush you into clicking or sending money before you have time to think.",
        },
        {
            "title": "5. Links & Attachments",
            "tone": ti_tone,
            "what_checked": "We checked every web link and attached file against known scam lists and live website records.",
            "what_found": ti_found,
            "why_matters": "We never assume a brand-new, unseen link is safe just because it isn't on a scam list yet.",
        },
    ]

    # 503a Artifact Pointer Traversal
    citations = []
    for op in b300["opinions"]:
        ptr = b100["pointers"].get(op["pointer_id"], {})
        citations.append({
            "pointer_id": op["pointer_id"],
            "line_id": ptr.get("line_id", f"L{op['line_num']:04d}"),
            "line_num": ptr.get("line_num", op["line_num"]),
            "source_id": op["source_id"],
            "label": op["label"],
            "op_initial": op["opinion"],
            "op_discounted": op["discounted_opinion"],
            "note": op["discount_note"],
            "snippet": ptr.get("snippet", ""),
        })

    infra_desc = (
        f"{b300['provider']} ({b300['origin_asn']}, matched via {b300['matched_via']})"
        if b300["origin_status"] == "RESOLVED"
        else "UNRESOLVED_ORIGIN (no KB match in sending path)"
    )

    plain_english = (
        f"{friendly_action} — Risk Level: {risk_100} out of 100 ({risk_label}). "
        f"{likely_range_text} {mixed_clues_text} {rationale}"
    )

    return {
        "gateway_action": action,
        "friendly_action": friendly_action,
        "action_code": action_code,
        "badge": badge,
        "risk_score_100": risk_100,
        "risk_label": risk_label,
        "likely_range_text": likely_range_text,
        "ci_low_pct": ci_low_pct,
        "ci_high_pct": ci_high_pct,
        "mixed_clues_text": mixed_clues_text,
        "plain_stages": plain_stages,
        "infra_desc": infra_desc,
        "rationale": rationale,
        "citations": citations,
        "audit_log": b300["audit_log"],
        "plain_english_report": plain_english,
    }


def run_investigation(raw_eml, kb, title="Uploaded .eml Case", scenario_key="custom", dns_cache_col=None, emit=_noop_emit):
    """Execute full Block 100 -> 200 (+Live DNS) -> 401 -> 300 -> 400 -> 500 pipeline."""
    emit("stage_start", {"block": "100", "label": "Raw .eml Ingestion & Artifact Indexing"})
    b100 = block_100_ingest(raw_eml)
    b200 = block_200_extract(b100, kb, dns_cache_col=dns_cache_col, emit=emit)
    b401 = block_401_form_opinions(b200, emit=emit)
    b300 = block_300_discount(b100, b200, b401, kb, emit=emit)
    b400 = block_400_fuse(b300, emit=emit)
    b500 = block_500_report(b100, b200, b300, b400, kb, emit=emit)

    return {
        "title": title,
        "scenario_key": scenario_key,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "triage_status": "OPEN",
        "triage_notes": "",
        "raw_eml": raw_eml,
        "block_100": b100,
        "block_200": b200,
        "block_401_initial": b401,
        "block_300_trust": b300,
        "block_400_fusion": b400,
        "block_500_report": b500,
    }
