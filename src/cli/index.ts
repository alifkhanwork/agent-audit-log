import { Command } from 'commander';
import pc from 'picocolors';
import fs from 'node:fs';
import path from 'node:path';
import { FileAccessWatcher } from '../capture/fileWatcher';
import { CommandLogCapture } from '../capture/commandLog';
import { TamperEvidentChain, SealedAuditLog } from '../log/tamperEvidence';
import { AuditSanitizer } from '../redact/sanitizer';
import { ReportGenerator } from '../export/reportGenerator';

const program = new Command();

program
  .name('agent-audit-log')
  .description('Tamper-evident, structured audit log of AI agent sessions')
  .version('0.1.0');

program
  .command('run')
  .description('Wrap an AI agent command and record tamper-evident audit logs')
  .option('-o, --out-dir <dir>', 'Output directory for audit log artifacts', '.agent-audit-log')
  .argument('<cmd>', 'Agent command to run')
  .argument('[args...]', 'Command arguments')
  .action(async (cmd: string, args: string[], options: { outDir: string }) => {
    console.log(pc.bold(pc.cyan('\n🛡️ agent-audit-log: Session Recorder Starting...\n')));

    const chain = new TamperEvidentChain();
    const fileWatcher = new FileAccessWatcher(process.cwd());
    const commandLog = new CommandLogCapture();

    fileWatcher.start();
    console.log(pc.gray(`  ✔ File watcher attached (${process.cwd()})`));

    // Record session start
    chain.addEntry(
      AuditSanitizer.sanitizeObject({
        type: 'session_start',
        command: cmd,
        args,
        timestamp: new Date().toISOString(),
      })
    );

    console.log(pc.bold(pc.green(`  🚀 Executing wrapped command: ${cmd} ${args.join(' ')}\n`)));
    const execRes = await commandLog.executeAndLog(cmd, args);

    const fileEvents = await fileWatcher.stop();
    const cmdEvents = commandLog.getEvents();

    for (const fEv of fileEvents) {
      chain.addEntry(AuditSanitizer.sanitizeObject(fEv));
    }

    for (const cEv of cmdEvents) {
      chain.addEntry(AuditSanitizer.sanitizeObject(cEv));
    }

    chain.addEntry(
      AuditSanitizer.sanitizeObject({
        type: 'session_end',
        exitCode: execRes.exitCode,
        timestamp: new Date().toISOString(),
      })
    );

    const sealedLog = chain.seal();

    const outDir = path.resolve(options.outDir);
    if (!fs.existsSync(outDir)) {
      fs.mkdirSync(outDir, { recursive: true });
    }

    const jsonPath = path.join(outDir, 'audit-log.json');
    const mdPath = path.join(outDir, 'audit-log.md');
    const htmlPath = path.join(outDir, 'audit-log.html');

    ReportGenerator.exportJson(sealedLog, jsonPath);
    ReportGenerator.exportMarkdown(sealedLog, mdPath);
    ReportGenerator.exportHtml(sealedLog, htmlPath);

    console.log(pc.bold(pc.green('\n✅ Session Completed & Audit Log Sealed!')));
    console.log(`  Root Hash: ${pc.bold(sealedLog.finalRootHash.slice(0, 16) + '...')}`);
    console.log(`  JSON Log:  ${pc.gray(jsonPath)}`);
    console.log(`  Markdown:  ${pc.gray(mdPath)}`);
    console.log(`  HTML:      ${pc.gray(htmlPath)}\n`);

    if (execRes.exitCode !== 0) {
      process.exit(execRes.exitCode);
    }
  });

program
  .command('verify')
  .description('Verify the tamper-evident hash chain of a sealed audit log')
  .argument('<logfile>', 'Path to audit-log.json')
  .action((logfile: string) => {
    const absPath = path.resolve(logfile);
    if (!fs.existsSync(absPath)) {
      console.error(pc.red(`❌ Log file not found: ${absPath}`));
      process.exit(1);
    }

    try {
      const raw = fs.readFileSync(absPath, 'utf8');
      const sealedLog = JSON.parse(raw) as SealedAuditLog;

      console.log(pc.bold(pc.cyan('\n🔍 Verifying Audit Log Chain Integrity...\n')));
      const result = TamperEvidentChain.verifyChain(sealedLog);

      if (result.valid) {
        console.log(pc.bold(pc.green(`✅ INTEGRITY PASSED: Hash chain is valid and untampered.`)));
        console.log(`  Session ID: ${sealedLog.sessionId}`);
        console.log(`  Root Hash:  ${sealedLog.finalRootHash}\n`);
      } else {
        console.log(pc.bold(pc.red(`❌ INTEGRITY FAILED: Log has been tampered with or corrupted!`)));
        console.log(`  Error: ${result.error}`);
        if (result.brokenIndex !== undefined) {
          console.log(`  Broken Entry Index: ${result.brokenIndex}`);
        }
        console.log('');
        process.exit(1);
      }
    } catch (err: any) {
      console.error(pc.red(`❌ Failed to parse audit log: ${err.message}`));
      process.exit(1);
    }
  });

program
  .command('report')
  .description('Generate Markdown and HTML reports from a sealed audit-log.json')
  .argument('<logfile>', 'Path to audit-log.json')
  .option('-o, --out-dir <dir>', 'Output directory', '.')
  .action((logfile: string, options: { outDir: string }) => {
    const absPath = path.resolve(logfile);
    if (!fs.existsSync(absPath)) {
      console.error(pc.red(`❌ Log file not found: ${absPath}`));
      process.exit(1);
    }

    try {
      const raw = fs.readFileSync(absPath, 'utf8');
      const sealedLog = JSON.parse(raw) as SealedAuditLog;

      const outDir = path.resolve(options.outDir);
      const mdPath = path.join(outDir, 'audit-log.md');
      const htmlPath = path.join(outDir, 'audit-log.html');

      ReportGenerator.exportMarkdown(sealedLog, mdPath);
      ReportGenerator.exportHtml(sealedLog, htmlPath);

      console.log(pc.green(`✔ Exported Markdown report to ${mdPath}`));
      console.log(pc.green(`✔ Exported HTML report to ${htmlPath}`));
    } catch (err: any) {
      console.error(pc.red(`❌ Failed to generate report: ${err.message}`));
      process.exit(1);
    }
  });

program.parse(process.argv);
