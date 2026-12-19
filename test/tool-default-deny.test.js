'use strict';

/**
 * Regression tests for the default-deny tool registry policy.
 *
 * SECURITY.md states: "Tools are default-deny. An unregistered tool cannot run."
 * These tests pin that boundary across empty registries, the default registry,
 * explicit task allowlists, prototype-property and non-string tool names, and
 * confirm a registered allowlisted tool still executes normally.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { Audit } = require('../aegis/audit');
const {
  ToolRegistry,
  ToolNotFoundError,
  buildDefaultRegistry,
} = require('../aegis/tools/registry');

function tmpAuditSink() {
  const events = [];
  return { events, audit: { append: (e) => events.push(e) } };
}

test('default-deny: registered allowlisted tool succeeds on the default registry', async () => {
  const registry = buildDefaultRegistry();
  const sink = tmpAuditSink();

  assert.ok(registry.get('echo'), 'expected echo tool to be registered in default registry');

  const result = await registry.run('echo', { ping: 'ok' }, {
    allowedTools: ['echo'],
    audit: sink.audit,
  });

  assert.deepEqual(result, { ping: 'ok' });
  assert.equal(sink.events.some((ev) => ev.kind === 'tool.deny'), false);
  assert.equal(sink.events.some((ev) => ev.kind === 'tool.call.start' && ev.name === 'echo'), true);
  assert.equal(sink.events.some((ev) => ev.kind === 'tool.call.end' && ev.name === 'echo'), true);
});

test('default-deny: empty registry refuses an unregistered tool even when allowlisted', async () => {
  const registry = new ToolRegistry();
  const sink = tmpAuditSink();

  assert.equal(registry.get('unregistered.tool'), null);
  assert.deepEqual(registry.list(), []);

  await assert.rejects(
    () => registry.run('unregistered.tool', { cmd: 'id' }, {
      allowedTools: ['unregistered.tool'],
      maxRiskLevel: 'destructive',
      audit: sink.audit,
    }),
    (err) => err instanceof ToolNotFoundError && err.code === 'TOOL_NOT_FOUND',
  );

  assert.equal(sink.events.length, 1);
  assert.equal(sink.events[0].kind, 'tool.deny');
  assert.equal(sink.events[0].name, 'unregistered.tool');
  assert.equal(sink.events[0].reason, 'not_registered');
});

test('default-deny: default registry refuses unregistered tools regardless of allowlist or risk ceiling', async () => {
  const registry = buildDefaultRegistry();
  const sink = tmpAuditSink();
  const unregisteredNames = [
    'shell.exec',
    'fs.write',
    'http.external',
    'aegis.test.never_registered',
  ];

  for (const name of unregisteredNames) {
    assert.equal(registry.get(name), null, `expected "${name}" to be unregistered`);
    await assert.rejects(
      () => registry.run(name, {}, {
        allowedTools: [name, 'echo'],
        maxRiskLevel: 'destructive',
        audit: sink.audit,
      }),
      (err) => err instanceof ToolNotFoundError && err.code === 'TOOL_NOT_FOUND',
    );
  }

  assert.equal(sink.events.length, unregisteredNames.length);
  for (let i = 0; i < unregisteredNames.length; i += 1) {
    assert.equal(sink.events[i].kind, 'tool.deny');
    assert.equal(sink.events[i].name, unregisteredNames[i]);
    assert.equal(sink.events[i].reason, 'not_registered');
  }
});

test('default-deny: prototype-like, empty, and non-string tool names are refused and audited', async () => {
  const registry = buildDefaultRegistry();
  const badNames = ['__proto__', 'constructor', 'toString', 'hasOwnProperty', '', undefined, null, 42];

  for (const name of badNames) {
    assert.equal(registry.get(name), null);
    const sink = tmpAuditSink();
    await assert.rejects(
      () => registry.run(name, {}, {
        allowedTools: [name],
        audit: sink.audit,
      }),
      (err) => err instanceof ToolNotFoundError && err.code === 'TOOL_NOT_FOUND',
    );
    assert.equal(sink.events.length, 1);
    assert.equal(sink.events[0].kind, 'tool.deny');
    assert.equal(sink.events[0].name, name);
    assert.equal(sink.events[0].reason, 'not_registered');
  }
});

test('default-deny: refusal of an unregistered tool is recorded in the HMAC-chained audit log', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-default-deny-'));
  const logPath = path.join(dir, 'audit.log');
  const audit = new Audit(logPath, { key: 'test-audit-key' });
  try {
    const registry = buildDefaultRegistry();
    assert.equal(registry.get('missing.tool'), null);

    await assert.rejects(
      () => registry.run('missing.tool', {}, { allowedTools: ['missing.tool'], audit }),
      (err) => err instanceof ToolNotFoundError && err.code === 'TOOL_NOT_FOUND',
    );

    const verification = audit.verify();
    assert.equal(verification.ok, true);
    const records = audit.read();
    assert.equal(records.length, 1);
    assert.equal(records[0].event.kind, 'tool.deny');
    assert.equal(records[0].event.name, 'missing.tool');
    assert.equal(records[0].event.reason, 'not_registered');
  } finally {
    audit.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
