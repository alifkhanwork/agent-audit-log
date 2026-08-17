import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import chokidar, { FSWatcher } from 'chokidar';

export interface FileAccessEvent {
  id: string;
  type: 'file_access';
  operation: 'read' | 'write' | 'delete';
  filePath: string;
  timestamp: string;
  sizeBytes?: number;
  sha256?: string;
}

export class FileAccessWatcher {
  private watcher: FSWatcher | null = null;
  private events: FileAccessEvent[] = [];
  private targetDir: string;

  constructor(targetDir: string = process.cwd()) {
    this.targetDir = targetDir;
  }

  public start(): void {
    if (this.watcher) {
      return;
    }

    this.watcher = chokidar.watch(this.targetDir, {
      ignored: [
        /(^|[\/\\])\../, // ignore dotfiles
        '**/node_modules/**',
        '**/dist/**',
        '**/.git/**',
        '**/audit-log.*',
      ],
      persistent: true,
      ignoreInitial: true,
    });

    this.watcher.on('add', (filePath) => this.recordEvent('write', filePath));
    this.watcher.on('change', (filePath) => this.recordEvent('write', filePath));
    this.watcher.on('unlink', (filePath) => this.recordEvent('delete', filePath));
  }

  public recordManualAccess(operation: 'read' | 'write' | 'delete', filePath: string): void {
    this.recordEvent(operation, filePath);
  }

  private recordEvent(operation: 'read' | 'write' | 'delete', filePath: string): void {
    const relPath = path.relative(this.targetDir, filePath);
    const timestamp = new Date().toISOString();

    let sizeBytes: number | undefined;
    let sha256: string | undefined;

    if (operation !== 'delete' && fs.existsSync(filePath)) {
      try {
        const stats = fs.statSync(filePath);
        if (stats.isFile()) {
          sizeBytes = stats.size;
          const content = fs.readFileSync(filePath);
          sha256 = crypto.createHash('sha256').update(content).digest('hex');
        }
      } catch {
        // Ignore read errors during atomic writes
      }
    }

    const event: FileAccessEvent = {
      id: `file-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      type: 'file_access',
      operation,
      filePath: relPath || filePath,
      timestamp,
      sizeBytes,
      sha256,
    };

    this.events.push(event);
  }

  public async stop(): Promise<FileAccessEvent[]> {
    if (this.watcher) {
      await this.watcher.close();
      this.watcher = null;
    }
    return this.events;
  }

  public getEvents(): FileAccessEvent[] {
    return [...this.events];
  }
}
