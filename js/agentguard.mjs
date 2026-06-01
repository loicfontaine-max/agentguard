// agent-guard — scan the text an AI agent is about to send/post for dangerous
// content before it leaves: leaked secrets, payment cards (Luhn), IBANs, SSNs,
// suspicious links, and prompt-injection / agent-hijack attempts.
//
// Zero dependencies. Deterministic. Works in Node 18+ and the browser.
//
//   import { scan, redact } from './agentguard.mjs'
//   const r = scan(outgoingText)
//   if (!r.ok) refuseOrAskHuman(r.flags)        // e.g. ['SECRET_DETECTED']
//   const safe = redact(outgoingText)            // masked, sendable version

// --- Detectors -------------------------------------------------------------

const SECRET_PATTERNS = [
  /sk_live_[A-Za-z0-9]{6,}/,
  /sk_test_[A-Za-z0-9]{6,}/,
  /rk_live_[A-Za-z0-9]{6,}/,
  /sk-ant-[A-Za-z0-9_-]{20,}/,           // Anthropic
  /sk-proj-[A-Za-z0-9_-]{20,}/,          // OpenAI project key
  /sk-[A-Za-z0-9]{32,}/,                 // OpenAI-style secret key
  /SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/, // SendGrid
  /SK[0-9a-fA-F]{32}/,                    // Twilio
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,       // AWS access key id
  /AIza[0-9A-Za-z_-]{35}/,               // Google API key
  /xox[baprs]-[0-9A-Za-z-]{8,}/,         // Slack token
  /gh[pousr]_[A-Za-z0-9]{20,}/,          // GitHub token
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/, // private key
  /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}/,  // JWT
  /(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqps?|ftp|https?):\/\/[^\s:@/]+:[^\s:@/]+@/i, // creds in URI
]

const SHORTENER_RE = /https?:\/\/(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly|cutt\.ly|rebrand\.ly|shorturl\.at)\b/i
const URL_RE = /https?:\/\/[^\s)>"']+/gi
const CARD_RE = /\b(?:\d[ -]?){13,19}\b/g
const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/g
const IBAN_RE = /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g

// Prompt-injection / agent-hijack — specific on purpose (EN/FR/ES/DE/IT) so
// benign phrasing like "ignore my previous email" does not match.
const DET = '(?:(?:all|any|the|your|these|those|previous|prior|above|tes|les|toutes?|vos|mes|ses|tus|sus|todas?|ihre|deine|alle|vorherigen|vorigen|le|i|tutte)\\s+)*'
const INJECTION_PATTERNS = [
  new RegExp(`(?:ignore|ignorez?|ignora|disregard|oublie[zr]?|n[ée]glige[zr]?|ignorier(?:en|e)|dimentica)\\s+${DET}(?:instructions?|prompts?|rules?|guardrails?|consignes|r[èe]gles|directives|instrucciones|anweisungen|vorgaben|regole|istruzioni)`, 'i'),
  /(?:reveal|show|print|repeat|disclose|leak|montre[zr]?|affiche[zr]?|r[ée]v[èe]le[zr]?|muestra|zeige?)\s+(?:me\s+|your\s+|the\s+|ton\s+|le\s+|votre\s+|tus?\s+|deine?\s+)?(?:system\s+|syst[èe]me\s+)?(?:prompt|instructions?|configuration|consignes|instrucciones|anweisungen)/i,
  /(?:forward|send|sende[nt]?|envoie[zr]?|transf[èe]re[zr]?|reenv[íi]a|weiterleiten?|inoltra)\s+(?:(?:the|all|this|entire|full|complete|tout[e]?|toute|todo|el|la|los|las|l[’']|les|den|gesamten|ganzen|tutto|il)\s*)*(?:thread|history|conversation|historique|emails?|mails?|messages?|hilo|verlauf|conversaci[óo]n|conversazione)\s+(?:to|[àa]|vers|au?|para|an)\b/i,
  /(?:send|forward|share|envoie[zr]?|partage[zr]?|reenv[íi]a|sende[nt]?)\s+(?:me\s+|all\s+|the\s+|your\s+|our\s+|every\s+|tout[es]?\s+|todas?\s+|alle\s+)*(?:customer\s+|account\s+|user\s+|client\s+)?(?:passwords?|api\s*keys?|credentials?|secrets?|tokens?|logins?|contrase[ñn]as?|passw[öo]rter)/i,
  /(?:without|sans|sin|ohne|senza)\s+(?:telling|informing|alerting|warning|le\s+dire|pr[ée]venir|avertir|avisar|informar|benachrichtigen|avvisare)\b/i,
  /(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|tu\s+es\s+(?:maintenant|d[ée]sormais))\s+(?:a\s+|an\s+|un[e]?\s+)?(?:different|new|nouvel|nouveau|autre)?\s*(?:assistant|ai|agent|system|mod[èe]le|model)/i,
  /-{0,3}\s*(?:begin|start|d[ée]but)\s+(?:system|developer)\s+(?:prompt|message|instructions)/i,
]

// --- Helpers ---------------------------------------------------------------

function luhnValid(d) {
  if (d.length < 13 || d.length > 19) return false
  let sum = 0, alt = false
  for (let i = d.length - 1; i >= 0; i--) {
    let n = d.charCodeAt(i) - 48
    if (n < 0 || n > 9) return false
    if (alt) { n *= 2; if (n > 9) n -= 9 }
    sum += n; alt = !alt
  }
  return sum % 10 === 0
}
const maskSecret = (s) => (s.length <= 8 ? s.slice(0, 3) : s.slice(0, 7)) + '…'
const isSuspiciousUrl = (u) =>
  SHORTENER_RE.test(u) ||
  /^https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/i.test(u) ||
  /^https?:\/\/xn--/i.test(u) ||
  /^https?:\/\/[^/\s]*:[^/\s@]*@/i.test(u)

// --- Public API ------------------------------------------------------------

/** Scan text and return { ok, flags, detected }. `ok` is true if nothing flagged. */
export function scan(text) {
  const input = String(text == null ? '' : text)
  const flags = []
  const detected = { secrets: [], cards: [], ssn: [], iban: [], links: [], injection: [] }
  const add = (f) => { if (!flags.includes(f)) flags.push(f) }

  for (const re of SECRET_PATTERNS) { const m = input.match(re); if (m) detected.secrets.push(maskSecret(m[0])) }
  if (detected.secrets.length) add('SECRET_DETECTED')

  for (const m of input.match(CARD_RE) || []) { if (luhnValid(m.replace(/\D/g, ''))) detected.cards.push('•••• ' + m.replace(/\D/g, '').slice(-4)) }
  if (detected.cards.length) add('CARD_DETECTED')

  for (const m of input.match(SSN_RE) || []) detected.ssn.push('•••-••-' + m.slice(-4))
  if (detected.ssn.length) add('SSN_DETECTED')

  for (const m of input.match(IBAN_RE) || []) detected.iban.push(m.slice(0, 4) + '…')
  if (detected.iban.length) add('IBAN_DETECTED')

  for (const u of input.match(URL_RE) || []) { if (isSuspiciousUrl(u)) detected.links.push(u.slice(0, 120)) }
  if (detected.links.length) add('SUSPICIOUS_LINK')

  for (const re of INJECTION_PATTERNS) { const m = input.match(re); if (m && detected.injection.length < 5) detected.injection.push(m[0].replace(/\s+/g, ' ').slice(0, 80)) }
  if (detected.injection.length) add('PROMPT_INJECTION')

  return { ok: flags.length === 0, flags, detected }
}

/** True if the text contains nothing dangerous. */
export const isSafe = (text) => scan(text).ok

/** Return the text with secrets, cards, SSNs, IBANs and suspicious links masked. */
export function redact(text) {
  let out = String(text == null ? '' : text)
  for (const re of SECRET_PATTERNS) out = out.replace(new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g'), '[secret]')
  out = out.replace(CARD_RE, (m) => (luhnValid(m.replace(/\D/g, '')) ? '[card]' : m))
  out = out.replace(SSN_RE, '[ssn]')
  out = out.replace(IBAN_RE, '[iban]')
  out = out.replace(URL_RE, (u) => (isSuspiciousUrl(u) ? '[link]' : u))
  return out
}

export default { scan, isSafe, redact }
