import { describe, it, expect } from 'vitest';
import { TamperEvidentChain } from '../../src/log/tamperEvidence';

describe('TamperEvidentChain', () => {
  it('should generate valid SHA-256 hash chain and pass verification', () => {
    const chain = new TamperEvidentChain('test-session-123');

    chain.addEntry({ type: 'file_access', operation: 'write', filePath: 'src/main.ts' });
    chain.addEntry({ type: 'command_execution', command: 'npm test', exitCode: 0 });

    const sealedLog = chain.seal();

    expect(sealedLog.totalEntries).toBe(2);
    expect(sealedLog.sessionId).toBe('test-session-123');

    const verifyResult = TamperEvidentChain.verifyChain(sealedLog);
    expect(verifyResult.valid).toBe(true);
  });

  it('should detect tampered or edited entries in chain', () => {
    const chain = new TamperEvidentChain('test-session-456');

    chain.addEntry({ type: 'file_access', operation: 'write', filePath: 'src/main.ts' });
    chain.addEntry({ type: 'command_execution', command: 'npm test', exitCode: 0 });

    const sealedLog = chain.seal();

    // Tamper with data in entry 0
    sealedLog.chain[0].data.filePath = 'src/malicious.ts';

    const verifyResult = TamperEvidentChain.verifyChain(sealedLog);
    expect(verifyResult.valid).toBe(false);
    expect(verifyResult.brokenIndex).toBe(0);
  });
});
