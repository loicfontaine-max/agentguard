export type RiskFlag =
  | 'SECRET_DETECTED'
  | 'CARD_DETECTED'
  | 'SSN_DETECTED'
  | 'IBAN_DETECTED'
  | 'SUSPICIOUS_LINK'
  | 'PROMPT_INJECTION'

export interface Detected {
  secrets: string[]
  cards: string[]
  ssn: string[]
  iban: string[]
  links: string[]
  injection: string[]
}

export interface ScanResult {
  /** true when nothing dangerous was found */
  ok: boolean
  /** stable machine codes you can branch on */
  flags: RiskFlag[]
  /** what was found (sensitive values are masked) */
  detected: Detected
}

/** Scan text and return { ok, flags, detected }. */
export function scan(text: string): ScanResult
/** True if the text contains nothing dangerous. */
export function isSafe(text: string): boolean
/** Return the text with secrets, cards, SSNs, IBANs and suspicious links masked. */
export function redact(text: string): string

declare const _default: { scan: typeof scan; isSafe: typeof isSafe; redact: typeof redact }
export default _default
