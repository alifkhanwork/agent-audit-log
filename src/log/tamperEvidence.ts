import crypto from 'node:crypto';

export interface AuditLogItem {
  index: number;
  previousHash: string;
  hash: string;
  timestamp: string;
  data: any;
}

export interface SealedAuditLog {
  version: '1.0.0';
  sessionId: string;
  startTime: string;
  endTime: string;
  totalEntries: number;
  finalRootHash: string;
  chain: AuditLogItem[];
  warnings?: string[];
}

export class TamperEvidentChain {
  private chain: AuditLogItem[] = [];
  private previousHash: string = '0000000000000000000000000000000000000000000000000000000000000000';
  private sessionId: string;
  private startTime: string;
  private warnings: string[] = [];

  constructor(sessionId?: string) {
    this.sessionId = sessionId || `session-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
    this.startTime = new Date().toISOString();
  }

  public addEntry(data: any): AuditLogItem {
    const index = this.chain.length;
    const timestamp = new Date().toISOString();
    const payload = JSON.stringify({ index, previousHash: this.previousHash, timestamp, data });
    const hash = crypto.createHash('sha256').update(payload).digest('hex');

    const item: AuditLogItem = {
      index,
      previousHash: this.previousHash,
      hash,
      timestamp,
      data,
    };

    this.chain.push(item);
    this.previousHash = hash;
    return item;
  }

  public addWarning(warning: string): void {
    this.warnings.push(warning);
  }

  public seal(): SealedAuditLog {
    const endTime = new Date().toISOString();
    return {
      version: '1.0.0',
      sessionId: this.sessionId,
      startTime: this.startTime,
      endTime,
      totalEntries: this.chain.length,
      finalRootHash: this.previousHash,
      chain: this.chain,
      warnings: this.warnings.length > 0 ? this.warnings : undefined,
    };
  }

  public static verifyChain(sealedLog: SealedAuditLog): { valid: boolean; brokenIndex?: number; error?: string } {
    if (!sealedLog || !Array.isArray(sealedLog.chain)) {
      return { valid: false, error: 'Invalid log format: chain array missing' };
    }

    let expectedPrevHash = '0000000000000000000000000000000000000000000000000000000000000000';

    for (let i = 0; i < sealedLog.chain.length; i++) {
      const item = sealedLog.chain[i];

      if (item.index !== i) {
        return { valid: false, brokenIndex: i, error: `Index mismatch at position ${i}: expected ${i}, found ${item.index}` };
      }

      if (item.previousHash !== expectedPrevHash) {
        return { valid: false, brokenIndex: i, error: `Previous hash mismatch at index ${i}` };
      }

      const payload = JSON.stringify({
        index: item.index,
        previousHash: item.previousHash,
        timestamp: item.timestamp,
        data: item.data,
      });

      const recalculatedHash = crypto.createHash('sha256').update(payload).digest('hex');
      if (recalculatedHash !== item.hash) {
        return { valid: false, brokenIndex: i, error: `Hash recalculation mismatch at index ${i}` };
      }

      expectedPrevHash = item.hash;
    }

    if (sealedLog.finalRootHash !== expectedPrevHash) {
      return { valid: false, error: 'Final root hash does not match chain tip hash' };
    }

    return { valid: true };
  }
}
