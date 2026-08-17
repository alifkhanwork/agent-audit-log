import { describe, it, expect } from 'vitest';
import { AuditSanitizer } from '../../src/redact/sanitizer';

describe('AuditSanitizer', () => {
  it('should redact OpenAI API keys', () => {
    const raw = 'export OPENAI_API_KEY=sk-1234567890abcdef1234567890abcdef';
    const clean = AuditSanitizer.sanitizeString(raw);
    expect(clean).not.toContain('sk-1234567890abcdef1234567890abcdef');
    expect(clean).toContain('[REDACTED_OPENAI_KEY]');
  });

  it('should redact sensitive keys inside nested objects', () => {
    const obj = {
      cmd: 'run',
      apiKey: 'sk-ant-api03-1234567890abcdef1234567890',
      user: 'admin',
    };

    const clean = AuditSanitizer.sanitizeObject(obj);
    expect(clean.apiKey).toBe('[REDACTED_SENSITIVE_KEY]');
    expect(clean.user).toBe('admin');
  });
});
