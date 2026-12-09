"""Auto-seeder for knowledge_base (Block 600). No sample/preset .eml payloads are seeded."""

from app.db import get_collections


KNOWLEDGE_BASE_DEFAULT = {
    "_id": "kb_main_v1",
    "infra_profiles": [
        {
            "asn": "AS15169",
            "provider": "Google Workspace (GWS)",
            "tenant_type": "shared_saas",
            "discount_gamma": 0.75,
            "relay_signatures": ["mail-sor", "gmail.com", "googlemail.com", "smtp.gmail.com", "mail.google.com"],
            "notes": "Multi-tenant cloud email; valid SPF/DKIM does not guarantee tenant legitimacy.",
        },
        {
            "asn": "AS8075",
            "provider": "Microsoft 365 (M365)",
            "tenant_type": "shared_saas",
            "discount_gamma": 0.75,
            "relay_signatures": ["protection.outlook.com", "outlook.com", "office365"],
            "notes": "Multi-tenant cloud email; susceptible to compromised tenant BEC.",
        },
        {
            "asn": "AS16509",
            "provider": "Amazon SES",
            "tenant_type": "shared_transactional_relay",
            "discount_gamma": 0.80,
            "relay_signatures": ["amazonses.com", "ses.amazonaws.com"],
            "notes": "Shared bulk/transactional cloud relay.",
        },
        {
            "asn": "AS11377",
            "provider": "SendGrid",
            "tenant_type": "shared_saas",
            "discount_gamma": 0.80,
            "relay_signatures": ["sendgrid.net", "sendgrid.com"],
            "notes": "Shared SaaS transactional relay.",
        },
        {
            "asn": "AS19905",
            "provider": "Mailgun",
            "tenant_type": "shared_saas",
            "discount_gamma": 0.80,
            "relay_signatures": ["mailgun.org", "mailgun.net"],
            "notes": "Shared developer email API relay.",
        },
        {
            "asn": "AS14340",
            "provider": "Salesforce Marketing Cloud",
            "tenant_type": "shared_saas",
            "discount_gamma": 0.75,
            "relay_signatures": ["salesforce.com", "exacttarget.com"],
            "notes": "Multi-tenant CRM/marketing relay.",
        },
        {
            "asn": "AS2635",
            "provider": "Zoho Mail",
            "tenant_type": "shared_saas",
            "discount_gamma": 0.75,
            "relay_signatures": ["zoho.com", "zohomail.com"],
            "notes": "Multi-tenant cloud email provider.",
        },
        {
            "asn": "AS64512",
            "provider": "Private Enterprise Relay",
            "tenant_type": "private",
            "discount_gamma": 0.0,
            "relay_signatures": ["mail.python.org", "github.com"],
            "notes": "Dedicated private corporate/org ASN (Path C: Passthrough).",
        },
    ],
    "threat_intel": [
        {
            "indicator": "http://login-verify-corp-secure.example.com/auth",
            "type": "url",
            "verdict": "malicious",
            "source": "Internal SOC Feed",
        },
        {
            "indicator": "payroll-update-portal.bad-domain.test",
            "type": "domain",
            "verdict": "malicious",
            "source": "Global PhishFeed",
        },
        {
            "indicator": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "type": "sha256",
            "verdict": "malicious",
            "source": "MalwareBazaar",
        },
        {
            "indicator": "https://docs.python.org/3/",
            "type": "url",
            "verdict": "known_safe",
            "source": "Verified Allowlist",
        },
    ],
    "nlp_rules": [
        {
            "category": "Artificial Urgency / Account Threat",
            "pattern": r"\b(urgent|immediately|action required|within 24 hours|suspended|locked)\b",
            "weight": 0.28,
        },
        {
            "category": "Financial / Wire Coercion (BEC)",
            "pattern": r"\b(wire transfer|remittance|invoice|bank details|iban|swift|gift card)\b",
            "weight": 0.36,
        },
        {
            "category": "Credential Harvesting Intent",
            "pattern": r"\b(verify your account|confirm your password|reset password|login here|mfa|credentials)\b",
            "weight": 0.36,
        },
        {
            "category": "Brand / Executive Impersonation",
            "pattern": r"\b(ceo|cfo|executive|confidential|do not share|payroll|it helpdesk)\b",
            "weight": 0.24,
        },
        {
            "category": "Payload / Macro Call-to-Action",
            "pattern": r"\b(click here|download attachment|enable macros)\b",
            "weight": 0.24,
        },
    ],
    "policies": {
        "quarantine_threshold": 0.35,
        "block_threshold": 0.70,
        "high_uncertainty_threshold": 0.45,
    },
}


def ensure_seeded(force=False):
    """Seed knowledge_base if empty (or when force=True). Never seeds sample .eml payloads."""
    cols = get_collections()
    kb_col = cols["knowledge_base"]

    counts = {"knowledge_base": 0}
    if force or kb_col.count_documents({}) == 0:
        kb_col.delete_many({})
        kb_col.insert_one(KNOWLEDGE_BASE_DEFAULT)
        counts["knowledge_base"] = 1

    return counts
