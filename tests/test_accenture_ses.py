"""Tests differentiating tenant-aligned custom-domain SaaS mail vs unaligned shared-relay abuse."""

from app.engine import run_investigation
from app.seed import KNOWLEDGE_BASE_DEFAULT

EML_ACCENTURE_SES = """From: "Accenture Campus" <donotreply@email.indiacampus.accenture.com>
Return-Path: <0100019abc-999@email.indiacampus.accenture.com>
Received: from a9-68.smtp-out.amazonses.com (a9-68.smtp-out.amazonses.com. [54.240.9.68])
        by mx.google.com with ESMTPS id xyz123; Wed, 09 Dec 2026 10:15:00 -0800 (PST)
Authentication-Results: mx.google.com;
       dkim=pass header.i=@indiacampus.accenture.com header.s=ses2026;
       dkim=pass header.i=@amazonses.com header.s=6gbrjpgwjskckoa6a5zn6fwqkn67xbtw;
       spf=pass smtp.mailfrom=0100019abc-999@email.indiacampus.accenture.com;
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=email.indiacampus.accenture.com
DKIM-Signature: v=1; a=rsa-sha256; s=ses2026; d=indiacampus.accenture.com; bh=abc=; b=def=
DKIM-Signature: v=1; a=rsa-sha256; s=6gbrjpgwjskckoa6a5zn6fwqkn67xbtw; d=amazonses.com; bh=abc=; b=ghi=
Subject: Your Portal Login Details
Date: Wed, 09 Dec 2026 18:15:00 +0000
Message-ID: <msg-123@email.indiacampus.accenture.com>

Welcome! Here are your Login Details.
To set your password: Click on Forgot Password at https://indiacampus.accenture.com/portal/login
Security Reminder: Do not share your OTP with anyone.
Follow us: https://www.linkedin.com/company/accenture
"""

EML_UNALIGNED_SES_ABUSE = """From: "Finance CEO" <ceo@victim-corp.example>
Return-Path: <bounce-881@amazonses.com>
Received: from a10-12.smtp-out.amazonses.com (a10-12.smtp-out.amazonses.com [54.240.10.12])
        by mx.google.com with ESMTPS id abc456; Wed, 09 Dec 2026 10:20:00 -0800 (PST)
Authentication-Results: mx.google.com;
       dkim=pass header.i=@amazonses.com header.s=6gbrjpgwjskckoa6a5zn6fwqkn67xbtw;
       spf=pass smtp.mailfrom=bounce-881@amazonses.com;
       dmarc=none
DKIM-Signature: v=1; a=rsa-sha256; s=6gbrjpgwjskckoa6a5zn6fwqkn67xbtw; d=amazonses.com; bh=abc=; b=ghi=
Subject: URGENT: Confirm your password immediately
Date: Wed, 09 Dec 2026 18:20:00 +0000
Message-ID: <msg-999@amazonses.com>

Your account will be suspended within 24 hours. Please verify your account and confirm your password at https://evil-phish-portal.unindexed.example/login
"""


def run_tests():
    res_acc = run_investigation(EML_ACCENTURE_SES, KNOWLEDGE_BASE_DEFAULT, title="Accenture SES")
    b300_a = res_acc["block_300_trust"]
    b500_a = res_acc["block_500_report"]
    print("=== CASE A: Accenture Transactional via SES ===")
    print("alignment_mode:", b300_a["tenant_alignment_mode"], "gamma_eff:", b300_a["gamma_eff"])
    print("verdict:", b500_a["gateway_action"], "|", b500_a["friendly_action"], "| risk:", b500_a["risk_score_100"])
    print("url_status:", [u["status"] for u in res_acc["block_200"]["block_204"]["urls"]])
    print("plain_summary:", b500_a["plain_english_report"])

    assert b300_a["tenant_alignment_mode"] == "tenant_aligned_custom_domain"
    assert b300_a["gamma_eff"] == 0.15
    assert res_acc["block_200"]["block_204"]["urls"][0]["status"] == "first_party_verified"
    assert b500_a["gateway_action"] == "DELIVER", f"Expected DELIVER, got {b500_a['gateway_action']}"

    res_abuse = run_investigation(EML_UNALIGNED_SES_ABUSE, KNOWLEDGE_BASE_DEFAULT, title="Unaligned SES Abuse")
    b300_b = res_abuse["block_300_trust"]
    b500_b = res_abuse["block_500_report"]
    print("\n=== CASE B: Unaligned Shared-Relay Abuse via SES ===")
    print("alignment_mode:", b300_b["tenant_alignment_mode"], "gamma_eff:", b300_b["gamma_eff"])
    print("verdict:", b500_b["gateway_action"], "|", b500_b["friendly_action"], "| risk:", b500_b["risk_score_100"])
    print("url_status:", [u["status"] for u in res_abuse["block_200"]["block_204"]["urls"]])

    assert b300_b["tenant_alignment_mode"] == "unaligned_shared_relay"
    assert b300_b["gamma_eff"] == 0.90
    assert res_abuse["block_200"]["block_204"]["urls"][0]["status"] == "zero_day_unindexed"
    assert b500_b["gateway_action"] != "DELIVER"
    print("\nALL CALIBRATION TESTS PASSED")


if __name__ == "__main__":
    run_tests()
