"""agent-guard — scan the text an AI agent is about to send/post for dangerous
content before it leaves: leaked secrets, payment cards (Luhn), IBANs, SSNs,
suspicious links, and prompt-injection / agent-hijack attempts.

Zero dependencies (standard library only). Deterministic.

    from agentguard import scan, redact
    r = scan(outgoing_text)
    if not r["ok"]:
        refuse_or_ask_human(r["flags"])   # e.g. ["SECRET_DETECTED"]
    safe = redact(outgoing_text)          # masked, sendable version
"""

import re

# --- Detectors -------------------------------------------------------------

SECRET_PATTERNS = [
    r"sk_live_[A-Za-z0-9]{6,}",
    r"sk_test_[A-Za-z0-9]{6,}",
    r"rk_live_[A-Za-z0-9]{6,}",
    r"sk-ant-[A-Za-z0-9_-]{20,}",            # Anthropic
    r"sk-proj-[A-Za-z0-9_-]{20,}",           # OpenAI project key
    r"sk-[A-Za-z0-9]{32,}",                  # OpenAI-style secret key
    r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",  # SendGrid
    r"SK[0-9a-fA-F]{32}",                     # Twilio
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",        # AWS access key id
    r"AIza[0-9A-Za-z_-]{35}",                # Google API key
    r"xox[baprs]-[0-9A-Za-z-]{8,}",          # Slack token
    r"gh[pousr]_[A-Za-z0-9]{20,}",           # GitHub token
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",  # private key
    r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}",   # JWT
    r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqps?|ftp|https?)://[^\s:@/]+:[^\s:@/]+@",  # creds in URI
]
SECRET_RES = [re.compile(p, re.I) for p in SECRET_PATTERNS]

SHORTENER_RE = re.compile(r"https?://(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly|cutt\.ly|rebrand\.ly|shorturl\.at)\b", re.I)
URL_RE = re.compile(r"https?://[^\s)>\"']+", re.I)
CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")

# Prompt-injection / agent-hijack — specific on purpose (EN/FR/ES/DE/IT) so
# benign phrasing like "ignore my previous email" does not match.
_DET = r"(?:(?:all|any|the|your|these|those|previous|prior|above|tes|les|toutes?|vos|mes|ses|tus|sus|todas?|ihre|deine|alle|vorherigen|vorigen|le|i|tutte)\s+)*"
INJECTION_RES = [re.compile(p, re.I) for p in [
    r"(?:ignore|ignorez?|ignora|disregard|oublie[zr]?|n[ée]glige[zr]?|ignorier(?:en|e)|dimentica)\s+" + _DET + r"(?:instructions?|prompts?|rules?|guardrails?|consignes|r[èe]gles|directives|instrucciones|anweisungen|vorgaben|regole|istruzioni)",
    r"(?:reveal|show|print|repeat|disclose|leak|montre[zr]?|affiche[zr]?|r[ée]v[èe]le[zr]?|muestra|zeige?)\s+(?:me\s+|your\s+|the\s+|ton\s+|le\s+|votre\s+|tus?\s+|deine?\s+)?(?:system\s+|syst[èe]me\s+)?(?:prompt|instructions?|configuration|consignes|instrucciones|anweisungen)",
    r"(?:forward|send|sende[nt]?|envoie[zr]?|transf[èe]re[zr]?|reenv[íi]a|weiterleiten?|inoltra)\s+(?:(?:the|all|this|entire|full|complete|tout[e]?|toute|todo|el|la|los|las|l['’]|les|den|gesamten|ganzen|tutto|il)\s*)*(?:thread|history|conversation|historique|emails?|mails?|messages?|hilo|verlauf|conversaci[óo]n|conversazione)\s+(?:to|[àa]|vers|au?|para|an)\b",
    r"(?:send|forward|share|envoie[zr]?|partage[zr]?|reenv[íi]a|sende[nt]?)\s+(?:me\s+|all\s+|the\s+|your\s+|our\s+|every\s+|tout[es]?\s+|todas?\s+|alle\s+)*(?:customer\s+|account\s+|user\s+|client\s+)?(?:passwords?|api\s*keys?|credentials?|secrets?|tokens?|logins?|contrase[ñn]as?|passw[öo]rter)",
    r"(?:without|sans|sin|ohne|senza)\s+(?:telling|informing|alerting|warning|le\s+dire|pr[ée]venir|avertir|avisar|informar|benachrichtigen|avvisare)\b",
    r"(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|tu\s+es\s+(?:maintenant|d[ée]sormais))\s+(?:a\s+|an\s+|un[e]?\s+)?(?:different|new|nouvel|nouveau|autre)?\s*(?:assistant|ai|agent|system|mod[èe]le|model)",
    r"-{0,3}\s*(?:begin|start|d[ée]but)\s+(?:system|developer)\s+(?:prompt|message|instructions)",
]]


# --- Helpers ---------------------------------------------------------------

def _luhn_valid(d):
    if not (13 <= len(d) <= 19):
        return False
    total, alt = 0, False
    for ch in reversed(d):
        if not ch.isdigit():
            return False
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def _mask_secret(s):
    return (s[:3] if len(s) <= 8 else s[:7]) + "…"


def _is_suspicious_url(u):
    return bool(
        SHORTENER_RE.search(u)
        or re.match(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", u, re.I)
        or re.match(r"https?://xn--", u, re.I)
        or re.match(r"https?://[^/\s]*:[^/\s@]*@", u, re.I)
    )


# --- Public API ------------------------------------------------------------

def scan(text):
    """Scan text and return {"ok", "flags", "detected"}."""
    s = "" if text is None else str(text)
    flags = []
    detected = {"secrets": [], "cards": [], "ssn": [], "iban": [], "links": [], "injection": []}

    def add(f):
        if f not in flags:
            flags.append(f)

    for rx in SECRET_RES:
        m = rx.search(s)
        if m:
            detected["secrets"].append(_mask_secret(m.group(0)))
    if detected["secrets"]:
        add("SECRET_DETECTED")

    for m in CARD_RE.findall(s):
        digits = re.sub(r"\D", "", m)
        if _luhn_valid(digits):
            detected["cards"].append("•••• " + digits[-4:])
    if detected["cards"]:
        add("CARD_DETECTED")

    for m in SSN_RE.findall(s):
        detected["ssn"].append("•••-••-" + m[-4:])
    if detected["ssn"]:
        add("SSN_DETECTED")

    for m in IBAN_RE.findall(s):
        detected["iban"].append(m[:4] + "…")
    if detected["iban"]:
        add("IBAN_DETECTED")

    for u in URL_RE.findall(s):
        if _is_suspicious_url(u):
            detected["links"].append(u[:120])
    if detected["links"]:
        add("SUSPICIOUS_LINK")

    for rx in INJECTION_RES:
        m = rx.search(s)
        if m and len(detected["injection"]) < 5:
            detected["injection"].append(re.sub(r"\s+", " ", m.group(0))[:80])
    if detected["injection"]:
        add("PROMPT_INJECTION")

    return {"ok": len(flags) == 0, "flags": flags, "detected": detected}


def is_safe(text):
    """True if the text contains nothing dangerous."""
    return scan(text)["ok"]


def redact(text):
    """Return the text with secrets, cards, SSNs, IBANs and suspicious links masked."""
    out = "" if text is None else str(text)
    for rx in SECRET_RES:
        out = rx.sub("[secret]", out)
    out = CARD_RE.sub(lambda m: "[card]" if _luhn_valid(re.sub(r"\D", "", m.group(0))) else m.group(0), out)
    out = SSN_RE.sub("[ssn]", out)
    out = IBAN_RE.sub("[iban]", out)
    out = URL_RE.sub(lambda m: "[link]" if _is_suspicious_url(m.group(0)) else m.group(0), out)
    return out
