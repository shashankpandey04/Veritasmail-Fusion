"""Diagnostic test verifying sending infrastructure vs receiving MX (mx.google.com)."""

from app import create_app
from app.db import check_db_connection
from app.engine import run_investigation
from app.seed import KNOWLEDGE_BASE_DEFAULT, ensure_seeded

EML_SES_TO_GMAIL_MX = """Delivered-To: analyst@company.com
Received: by 2002:a05:6000:1234:b0:123:4567:89ab with SMTP id x12csp123456wri;
        Wed, 09 Dec 2026 10:15:00 -0800 (PST)
ARC-Authentication-Results: i=1; mx.google.com;
       dkim=pass header.i=@amazonses.com header.s=6gbrjpgwjskckoa6a5zn6fwqkn67xbtw header.b=abc123;
       spf=pass (google.com: domain of 0100019abc-1234@amazonses.com designates 54.240.9.68 as permitted sender) smtp.mailfrom=0100019abc-1234@amazonses.com;
       dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=pod.ai
Return-Path: <0100019abc-1234@amazonses.com>
Received: from a9-68.smtp-out.amazonses.com (a9-68.smtp-out.amazonses.com. [54.240.9.68])
        by mx.google.com with ESMTPS id abc123.45.2026.12.09.10.15.00
        for <analyst@company.com>
        (version=TLS1_3 cipher=TLS_AES_128_GCM_SHA256 bits=128/128);
        Wed, 09 Dec 2026 10:15:00 -0800 (PST)
Authentication-Results: mx.google.com;
       dkim=pass header.i=@amazonses.com header.s=6gbrjpgwjskckoa6a5zn6fwqkn67xbtw header.b=abc123;
       spf=pass (google.com: domain of 0100019abc-1234@amazonses.com designates 54.240.9.68 as permitted sender) smtp.mailfrom=0100019abc-1234@amazonses.com;
       dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=pod.ai
DKIM-Signature: v=1; a=rsa-sha256; q=dns/txt; c=relaxed/simple; s=6gbrjpgwjskckoa6a5zn6fwqkn67xbtw; d=amazonses.com; t=1765304100; bh=xyz=; h=From:Subject:Date; b=abc=
From: "Pod AI" <noreply@pod.ai>
Subject: Weekly Summary
Date: Wed, 09 Dec 2026 18:15:00 +0000
Message-ID: <0100019abc-1234@email.amazonses.com>

Hello, here is your weekly summary from Pod AI.
"""


def test_ses_not_attributed_to_gws():
    app = create_app()
    with app.app_context():
        ok, _ = check_db_connection()
        if ok:
            ensure_seeded(force=True)

    res = run_investigation(EML_SES_TO_GMAIL_MX, KNOWLEDGE_BASE_DEFAULT, title="SES to mx.google.com")
    b300 = res["block_300_trust"]
    b500 = res["block_500_report"]

    assert b300["origin_status"] == "RESOLVED"
    assert b300["provider"] == "Amazon SES", f"Expected Amazon SES, got {b300['provider']}"
    assert b300["tenant_type"] == "shared_transactional_relay"
    assert "Google Workspace" not in b300["provider"]
    assert "Google Workspace" not in b500["plain_english_report"]
    assert "UNRESOLVED" not in b500["plain_english_report"]

    print("provider:", b300["provider"])
    print("tenant_type:", b300["tenant_type"])
    print("origin_asn:", b300["origin_asn"])
    print("matched_via:", b300["matched_via"])
    print("gamma_eff:", b300["gamma_eff"])
    print("plain_english_report:", b500["plain_english_report"])
    for c in b500["citations"]:
        print(" ", c["source_id"], "|", c["op_initial"], "->", c["op_discounted"], "|", c["note"])


if __name__ == "__main__":
    test_ses_not_attributed_to_gws()
