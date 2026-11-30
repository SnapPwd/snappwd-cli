import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// Write a retrieved text secret into a dotenv file as KEY=value, so a caller
// (often an AI agent) can deliver a credential without ever printing it.

const ENV_KEY = /^[A-Za-z_][A-Za-z0-9_]*$/;
const PLAIN_VALUE = /^[A-Za-z0-9_./:@+=,%-]*$/;

export function assertEnvKey(key: string): void {
  if (!ENV_KEY.test(key)) {
    throw new Error(
      `Invalid variable name "${key}": use letters, digits and underscores, not starting with a digit. ` +
        'The secret was not opened.'
    );
  }
}

/**
 * Refuse a target that cannot be written, before the secret is burned:
 * a directory, a read-only file, or a missing or read-only parent directory.
 */
export function assertEnvFileWritable(filePath: string): void {
  const target = path.resolve(filePath);
  if (fs.existsSync(target)) {
    const stat = fs.statSync(target);
    if (!stat.isFile()) {
      throw new Error(`${target} is not a regular file. The secret was not opened.`);
    }
    try {
      fs.accessSync(target, fs.constants.R_OK | fs.constants.W_OK);
    } catch {
      throw new Error(`Cannot read and write ${target}. The secret was not opened.`);
    }
  }
  const dir = path.dirname(target);
  try {
    if (!fs.statSync(dir).isDirectory()) throw new Error('not a directory');
    fs.accessSync(dir, fs.constants.W_OK);
  } catch {
    throw new Error(`Cannot write to ${dir}. The secret was not opened.`);
  }
}

/**
 * Quote a value so dotenv parsers and POSIX shells read it back unchanged
 * where possible: bare when it is plain, single quotes when it has no single
 * quote or newline, otherwise double quotes with \\, \", \n escapes (dotenv
 * semantics; a shell `source` would not expand the \n).
 */
export function formatEnvValue(value: string): string {
  if (PLAIN_VALUE.test(value)) return value;
  if (!value.includes("'") && !/[\r\n]/.test(value)) return `'${value}'`;
  const escaped = value
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n');
  return `"${escaped}"`;
}

export interface EnvWriteResult {
  path: string;
  /** True when an existing KEY= line was replaced, false when appended. */
  replaced: boolean;
  /** Set when the target could not be written and a fallback file was used. */
  fallbackPath?: string;
  note?: string;
}

/** Replace the first `KEY=` (or `export KEY=`) line, or append one. */
export function upsertEnvLine(contents: string, key: string, value: string): { text: string; replaced: boolean } {
  const line = `${key}=${formatEnvValue(value)}`;
  const pattern = new RegExp(`^(\\s*(?:export\\s+)?)${key}\\s*=.*$`, 'm');
  const match = contents.match(pattern);
  if (match) {
    return { text: contents.replace(pattern, () => `${match[1]}${line}`), replaced: true };
  }
  const prefix = contents.length === 0 || contents.endsWith('\n') ? contents : `${contents}\n`;
  return { text: `${prefix}${line}\n`, replaced: false };
}

/**
 * Write KEY=value into filePath. The secret is already burned when this runs,
 * so a failed write must not lose it: fall back to a private temp file.
 */
export function writeEnvVar(filePath: string, key: string, value: string): EnvWriteResult {
  let target = path.resolve(filePath);
  let tmp: string | undefined;
  try {
    const exists = fs.existsSync(target);
    // Write through a symlink (e.g. .env -> shared/.env) instead of replacing it.
    if (exists) target = fs.realpathSync(target);
    const contents = exists ? fs.readFileSync(target, 'utf8') : '';
    const mode = exists ? fs.statSync(target).mode & 0o777 : 0o600;
    const { text, replaced } = upsertEnvLine(contents, key, value);

    // Write a sibling temp file and rename it over the target, so a crash
    // never leaves a half-written env file.
    tmp = path.join(path.dirname(target), `.${path.basename(target)}.snappwd-${process.pid}-${Date.now()}`);
    fs.writeFileSync(tmp, text, { mode, flag: 'wx' });
    fs.chmodSync(tmp, mode);
    fs.renameSync(tmp, target);
    return { path: target, replaced };
  } catch (error) {
    // Never leave a stray copy of the secret next to the target.
    if (tmp) fs.rmSync(tmp, { force: true });
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'snappwd-'));
    const fallbackPath = path.join(dir, path.basename(target) || '.env');
    fs.writeFileSync(fallbackPath, upsertEnvLine('', key, value).text, { flag: 'wx', mode: 0o600 });
    return {
      path: target,
      replaced: false,
      fallbackPath,
      note:
        `Could not write ${target} (${error instanceof Error ? error.message : String(error)}). ` +
        `The secret is already burned, so ${key} was saved to ${fallbackPath} instead.`,
    };
  }
}
