#!/usr/bin/env node
import { createInterface } from 'node:readline';
import { createAdapter, SUPPORTED_HARNESSES } from '../index.mjs';

function parseArgs(argv) {
  let harness;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--harness' || arg === '-H') {
      harness = argv[i + 1];
      i += 1;
    } else if (arg.startsWith('--harness=')) {
      harness = arg.slice('--harness='.length);
    } else if (arg === '--help' || arg === '-h') {
      return { help: true };
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return { harness, help: false };
}

function usage() {
  return `Usage: ap-adapter --harness <${SUPPORTED_HARNESSES.join('|')}>\nReads native harness JSONL from stdin and emits normalized JSONL to stdout.\n`;
}

async function main() {
  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error.message}\n${usage()}`);
    process.exitCode = 2;
    return;
  }

  if (parsed.help) {
    process.stdout.write(usage());
    return;
  }

  if (!parsed.harness || !SUPPORTED_HARNESSES.includes(parsed.harness)) {
    process.stderr.write(`Missing or unsupported --harness value. ${usage()}`);
    process.exitCode = 2;
    return;
  }

  const adapter = createAdapter(parsed.harness);
  const rl = createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  for await (const line of rl) {
    const events = adapter.pushLine(line);
    for (const event of events) {
      const ok = process.stdout.write(`${JSON.stringify(event)}\n`);
      if (!ok) {
        await new Promise(resolve => process.stdout.once('drain', resolve));
      }
    }
  }
}

await main();
