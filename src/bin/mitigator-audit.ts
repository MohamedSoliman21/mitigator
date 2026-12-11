#!/usr/bin/env node
import { readFileSync, readdirSync, lstatSync } from 'node:fs';
import { join, extname, basename } from 'node:path';
import { scanForSecrets } from '../validate/index.js';

interface AuditResult {
  filePath: string;
  vulnerabilities: {
    type: string;
    severity: 'HIGH' | 'MEDIUM' | 'LOW';
    message: string;
    line?: number;
  }[];
}

const isEnvFile = (fileName: string): boolean => {
  return fileName === '.env' || fileName.startsWith('.env.') || extname(fileName) === '.env';
};

/**
 * Strips JS/TS line and block comments while preserving string & template literals
 * (so URLs like `"https://example.com"` are never truncated).
 */
const stripJsComments = (source: string): string => {
  let out = '';
  let i = 0;
  const len = source.length;
  while (i < len) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === '"' || ch === "'" || ch === '`') {
      const quote = ch;
      out += ch;
      i++;
      while (i < len) {
        const c = source[i];
        out += c;
        if (c === '\\' && i + 1 < len) {
          out += source[i + 1];
          i += 2;
          continue;
        }
        i++;
        if (c === quote) break;
      }
      continue;
    }
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < len && source[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i + 1 < len && !(source[i] === '*' && source[i + 1] === '/')) i++;
      i += 2;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
};

const findFiles = (dir: string, fileList: string[] = []): string[] => {
  try {
    const files = readdirSync(dir);
    for (const file of files) {
      if (file === 'node_modules' || file === '.git' || file === 'dist' || file === 'coverage')
        continue;
      const filePath = join(dir, file);
      const stat = lstatSync(filePath);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        findFiles(filePath, fileList);
      } else {
        const ext = extname(file);
        if (
          ['.js', '.ts', '.mjs', '.cjs', '.jsx', '.tsx', '.json', '.yml', '.yaml'].includes(ext) ||
          isEnvFile(basename(file))
        ) {
          fileList.push(filePath);
        }
      }
    }
  } catch {}
  return fileList;
};

const auditFile = (filePath: string): AuditResult => {
  const result: AuditResult = { filePath, vulnerabilities: [] };
  try {
    const content = readFileSync(filePath, 'utf8');
    const ext = extname(filePath);

    // 1. Plaintext Secret Scanning (including .env, .env.*, .json, .yml, .js, .ts)
    const lines = content.split(/\r?\n/);
    lines.forEach((line, idx) => {
      if (scanForSecrets(line)) {
        result.vulnerabilities.push({
          type: 'Hardcoded Secret',
          severity: 'HIGH',
          message: `Potential plaintext API key or credential leak detected.`,
          line: idx + 1,
        });
      }
    });

    // 2. Dangerous File Sync / Path Traversal
    if (['.js', '.ts', '.mjs', '.cjs', '.jsx', '.tsx'].includes(ext)) {
      const strippedContent = stripJsComments(content);
      const traversalRegex =
        /fs\.(readFileSync|writeFileSync|readFile|writeFile)\(.*req\.(query|body|params)\./;
      if (traversalRegex.test(strippedContent)) {
        result.vulnerabilities.push({
          type: 'Potential Path Traversal',
          severity: 'HIGH',
          message:
            'Direct user input passed to a file system operation without path lock validation.',
        });
      }

      // 3. Unsafe Merging without prototype check
      if (strippedContent.includes('Object.assign(') || strippedContent.includes('JSON.parse(')) {
        if (
          !strippedContent.includes('safeMerge') &&
          !strippedContent.includes('safeJson') &&
          !strippedContent.includes('lockdownPrototypes') &&
          !strippedContent.includes('__proto__')
        ) {
          result.vulnerabilities.push({
            type: 'Prototype Pollution Risk',
            severity: 'MEDIUM',
            message:
              'Raw JSON parsing or object assignment used without Prototype Pollution defense.',
          });
        }
      }

      // 4. Missing secure headers in standard http/express setups
      if (
        strippedContent.includes('express()') &&
        !strippedContent.includes('expressMiddleware') &&
        !strippedContent.includes('helmet')
      ) {
        result.vulnerabilities.push({
          type: 'Missing Security Headers',
          severity: 'MEDIUM',
          message:
            'Express application instance created but no security middleware preset detected.',
        });
      }
    }
  } catch {}
  return result;
};

export const runAudit = (targetDir: string = '.'): AuditResult[] => {
  const files = findFiles(targetDir);
  const results: AuditResult[] = [];
  for (const file of files) {
    const res = auditFile(file);
    if (res.vulnerabilities.length > 0) {
      results.push(res);
    }
  }
  return results;
};

// Main Execution
export const main = () => {
  const args = process.argv.slice(2);
  const formatIdx = args.indexOf('--format');
  const format = formatIdx !== -1 ? args[formatIdx + 1] : 'text';
  const formatValIdx = formatIdx !== -1 ? formatIdx + 1 : -1;
  const target = args.find((a, idx) => !a.startsWith('--') && idx !== formatValIdx) || '.';

  const results = runAudit(target);

  if (format === 'json') {
    console.log(JSON.stringify(results, null, 2));
    const hasHigh = results.some((r) => r.vulnerabilities.some((v) => v.severity === 'HIGH'));
    process.exit(hasHigh ? 1 : 0);
    return;
  }

  if (format === 'sarif') {
    const sarif = {
      version: '2.1.0',
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      runs: [
        {
          tool: {
            driver: {
              name: 'mitigator-audit',
              informationUri: 'https://github.com/MohamedSoliman21/mitigator',
            },
          },
          results: results.flatMap((r) =>
            r.vulnerabilities.map((v) => ({
              ruleId: v.type.toLowerCase().replaceAll(/\s+/g, '-'),
              level: v.severity === 'HIGH' ? 'error' : 'warning',
              message: { text: v.message },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: r.filePath.replaceAll('\\', '/') },
                    region: v.line ? { startLine: v.line } : undefined,
                  },
                },
              ],
            })),
          ),
        },
      ],
    };
    console.log(JSON.stringify(sarif, null, 2));
    const hasHigh = results.some((r) => r.vulnerabilities.some((v) => v.severity === 'HIGH'));
    process.exit(hasHigh ? 1 : 0);
    return;
  }

  console.log(
    `🛡️  Mitigator Security Audit: Scanning [${target}] for vulnerabilities and configuration drifts...\n`,
  );

  let totalHigh = 0;
  let totalMedium = 0;

  if (results.length === 0) {
    console.log('✅ No security vulnerabilities or drifts found. Keep up the high standard!');
    process.exit(0);
    return;
  }

  results.forEach((res) => {
    console.log(`📂 File: ${res.filePath}`);
    res.vulnerabilities.forEach((vuln) => {
      const color = vuln.severity === 'HIGH' ? '\x1b[31m[HIGH]\x1b[0m' : '\x1b[33m[MEDIUM]\x1b[0m';
      if (vuln.severity === 'HIGH') totalHigh++;
      if (vuln.severity === 'MEDIUM') totalMedium++;
      const lineStr = vuln.line ? ` (line ${vuln.line})` : '';
      console.log(`  ${color} ${vuln.type}: ${vuln.message}${lineStr}`);
    });
    console.log('');
  });

  console.log(
    `📊 Audit Summary: Found ${totalHigh} HIGH and ${totalMedium} MEDIUM severity alerts.`,
  );
  if (totalHigh > 0) {
    console.log(
      '\x1b[31m❌ Audit Failed: Critical vulnerabilities must be resolved before merging.\x1b[0m',
    );
    process.exit(1);
  } else {
    console.log('\x1b[32m⚠️  Audit Passed with warnings.\x1b[0m');
    process.exit(0);
  }
};

// Only execute when run directly
/* v8 ignore next 11 */
if (
  (typeof require !== 'undefined' && require.main === module) ||
  (process.argv[1] &&
    (process.argv[1].endsWith('mitigator-audit') ||
      process.argv[1].endsWith('mitigator-audit.js') ||
      process.argv[1].endsWith('mitigator-audit.ts')))
) {
  main();
}
