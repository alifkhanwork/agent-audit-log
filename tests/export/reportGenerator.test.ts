import { describe, it, expect } from 'vitest';
import { TamperEvidentChain } from '../../src/log/tamperEvidence';
import { ReportGenerator } from '../../src/export/reportGenerator';

describe('ReportGenerator', () => {
  it('should generate Markdown report with activity tables', () => {
    const chain = new TamperEvidentChain('test-session-report');
    chain.addEntry({ type: 'file_access', operation: 'write', filePath: 'src/auth.ts', sizeBytes: 120, sha256: 'abc123hash', timestamp: new Date().toISOString() });
    chain.addEntry({ type: 'command_execution', command: 'npm test', args: [], exitCode: 0, durationMs: 150, timestamp: new Date().toISOString() });

    const sealedLog = chain.seal();
    const md = ReportGenerator.generateMarkdown(sealedLog);

    expect(md).toContain('# AI Agent Session Audit Report');
    expect(md).toContain('INTEGRITY VERIFIED (PASSED)');
    expect(md).toContain('`src/auth.ts`');
    expect(md).toContain('`npm test`');
  });
});
