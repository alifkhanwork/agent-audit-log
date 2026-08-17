import { spawn } from 'node:child_process';

export interface CommandExecutionEvent {
  id: string;
  type: 'command_execution';
  command: string;
  args: string[];
  exitCode: number;
  durationMs: number;
  timestamp: string;
  stdoutSnippet?: string;
  stderrSnippet?: string;
}

export class CommandLogCapture {
  private events: CommandExecutionEvent[] = [];

  public async executeAndLog(command: string, args: string[] = [], cwd: string = process.cwd()): Promise<{ exitCode: number; stdout: string; stderr: string }> {
    const startTime = Date.now();
    const timestamp = new Date().toISOString();

    return new Promise((resolve) => {
      let stdout = '';
      let stderr = '';

      const child = spawn(command, args, {
        cwd,
        shell: true,
        env: process.env,
      });

      child.stdout?.on('data', (chunk) => {
        stdout += chunk.toString();
        process.stdout.write(chunk);
      });

      child.stderr?.on('data', (chunk) => {
        stderr += chunk.toString();
        process.stderr.write(chunk);
      });

      child.on('close', (code) => {
        const exitCode = code ?? 0;
        const durationMs = Date.now() - startTime;

        const event: CommandExecutionEvent = {
          id: `cmd-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          type: 'command_execution',
          command,
          args,
          exitCode,
          durationMs,
          timestamp,
          stdoutSnippet: stdout.trim().slice(0, 500) || undefined,
          stderrSnippet: stderr.trim().slice(0, 500) || undefined,
        };

        this.events.push(event);
        resolve({ exitCode, stdout, stderr });
      });

      child.on('error', (err) => {
        const durationMs = Date.now() - startTime;
        const event: CommandExecutionEvent = {
          id: `cmd-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          type: 'command_execution',
          command,
          args,
          exitCode: 1,
          durationMs,
          timestamp,
          stderrSnippet: err.message,
        };

        this.events.push(event);
        resolve({ exitCode: 1, stdout: '', stderr: err.message });
      });
    });
  }

  public recordCommand(event: Omit<CommandExecutionEvent, 'id' | 'type'>): CommandExecutionEvent {
    const fullEvent: CommandExecutionEvent = {
      ...event,
      id: `cmd-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      type: 'command_execution',
    };
    this.events.push(fullEvent);
    return fullEvent;
  }

  public getEvents(): CommandExecutionEvent[] {
    return [...this.events];
  }
}
