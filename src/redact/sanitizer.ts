const SECRET_PATTERNS = [
  // OpenAI / Anthropic / Generic API keys
  { pattern: /(sk-[a-zA-Z0-9_-]{20,})/g, replacement: '[REDACTED_OPENAI_KEY]' },
  { pattern: /(sk-ant-api[a-zA-Z0-9_-]{20,})/g, replacement: '[REDACTED_ANTHROPIC_KEY]' },
  { pattern: /(AIzaSy[a-zA-Z0-9_-]{33})/g, replacement: '[REDACTED_GEMINI_KEY]' },
  // AWS Access Key ID / Secret Key
  { pattern: /(AKIA[0-9A-Z]{16})/g, replacement: '[REDACTED_AWS_KEY_ID]' },
  { pattern: /(aws_secret_access_key\s*=\s*)([a-zA-Z0-9\/+]{40})/gi, replacement: '$1[REDACTED_AWS_SECRET]' },
  // GitHub Tokens
  { pattern: /(ghp_[a-zA-Z0-9]{36})/g, replacement: '[REDACTED_GITHUB_TOKEN]' },
  { pattern: /(github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59})/g, replacement: '[REDACTED_GITHUB_PAT]' },
  // JWT Tokens
  { pattern: /(eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})/g, replacement: '[REDACTED_JWT]' },
  // Bearer Authorization Headers
  { pattern: /(Bearer\s+)[a-zA-Z0-9\._-]{20,}/gi, replacement: '$1[REDACTED_BEARER_TOKEN]' },
];

export class AuditSanitizer {
  public static sanitizeString(text: string): string {
    if (!text) {
      return text;
    }

    let sanitized = text;
    for (const rule of SECRET_PATTERNS) {
      sanitized = sanitized.replace(rule.pattern, rule.replacement);
    }
    return sanitized;
  }

  public static sanitizeObject<T>(obj: T): T {
    if (obj === null || obj === undefined) {
      return obj;
    }

    if (typeof obj === 'string') {
      return this.sanitizeString(obj) as unknown as T;
    }

    if (Array.isArray(obj)) {
      return obj.map((item) => this.sanitizeObject(item)) as unknown as T;
    }

    if (typeof obj === 'object') {
      const sanitizedObj: any = {};
      for (const [key, value] of Object.entries(obj)) {
        // Redact key names containing secret/password/token/apiKey
        if (/secret|token|password|api_?key|auth/i.test(key) && typeof value === 'string') {
          sanitizedObj[key] = '[REDACTED_SENSITIVE_KEY]';
        } else {
          sanitizedObj[key] = this.sanitizeObject(value);
        }
      }
      return sanitizedObj as T;
    }

    return obj;
  }
}
