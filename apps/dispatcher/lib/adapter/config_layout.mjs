import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import { join, normalize, relative, resolve, sep } from 'node:path';

export const SUPPORTED_HARNESSES = Object.freeze(['pi', 'claude', 'codex', 'agy']);
export const SANDBOX_TOOLS = Object.freeze(['bash', 'read', 'write', 'edit']);
export const SANDBOX_CAPABILITY_TOOLS = Object.freeze([
  'create_sandbox',
  'list_sandboxes',
  'cancel_sandbox',
  'exec',
  'read_file',
  'write_file',
  'wait_sandbox',
  'sandbox_logs',
  'read_sandbox_artifact',
]);

const SAFE_SEGMENT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

function assertSafeRelativePath(relPath, label) {
  if (typeof relPath !== 'string' || relPath.length === 0 || relPath.includes('\0')) {
    throw new Error(`Invalid ${label}: must be a non-empty string`);
  }
  const normalized = normalize(relPath);
  if (normalized.startsWith('..') || normalized.startsWith(sep) || /^[A-Za-z]:/.test(normalized)) {
    throw new Error(`Invalid ${label}: path traversal or absolute path is not allowed (${relPath})`);
  }
  const parts = normalized.split(sep).filter(Boolean);
  if (parts.length === 0 || parts.some(part => part === '.' || part === '..')) {
    throw new Error(`Invalid ${label}: contains disallowed path segments (${relPath})`);
  }
  return parts.join(sep);
}

function assertConfinedPath(rootDir, targetPath) {
  const rel = relative(rootDir, targetPath);
  if (rel.startsWith('..') || rel === '' || resolve(rootDir, rel) !== resolve(targetPath)) {
    throw new Error(`Path escapes confinement boundary: ${targetPath}`);
  }
}

function normalizeModelEndpoint(model) {
  if (typeof model === 'string' && model.trim().length > 0) {
    return { url: model.trim() };
  }
  if (model && typeof model === 'object' && typeof model.url === 'string' && model.url.trim().length > 0) {
    return {
      url: model.url.trim(),
      ...(typeof model.modelId === 'string' && model.modelId ? { modelId: model.modelId } : {}),
    };
  }
  throw new Error('Template endpoints.model must be configured with a non-empty URL');
}

function normalizeSandboxEndpoint(sandbox) {
  if (!sandbox) return null;
  if (typeof sandbox === 'string' && sandbox.trim().length > 0) {
    return {
      url: sandbox.trim(),
      tools: [...SANDBOX_TOOLS],
    };
  }
  if (typeof sandbox === 'object') {
    const url = typeof sandbox.url === 'string' && sandbox.url.trim()
      ? sandbox.url.trim()
      : (typeof sandbox.socket === 'string' && sandbox.socket.trim() ? sandbox.socket.trim() : null);
    if (!url) return null;
    const requestedTools = Array.isArray(sandbox.tools)
      ? sandbox.tools.filter(tool => SANDBOX_TOOLS.includes(tool))
      : [...SANDBOX_TOOLS];
    const headers = normalizeMcpHeaders(sandbox);
    const defaultSandboxId = typeof sandbox.defaultSandboxId === 'string' && sandbox.defaultSandboxId.trim()
      ? sandbox.defaultSandboxId.trim()
      : (typeof sandbox.default_sandbox_id === 'string' && sandbox.default_sandbox_id.trim()
        ? sandbox.default_sandbox_id.trim()
        : null);
    return {
      url,
      ...(typeof sandbox.socket === 'string' && sandbox.socket.trim() ? { socket: sandbox.socket.trim() } : {}),
      ...(headers ? { headers } : {}),
      ...(defaultSandboxId ? { defaultSandboxId } : {}),
      tools: requestedTools.length > 0 ? requestedTools : [...SANDBOX_TOOLS],
    };
  }
  return null;
}

function normalizeSandboxCapability(capability) {
  if (!capability || typeof capability !== 'object') return null;
  const endpoint = typeof capability.endpoint === 'string' && capability.endpoint.trim()
    ? capability.endpoint.trim()
    : (typeof capability.url === 'string' && capability.url.trim() ? capability.url.trim() : null);
  if (!endpoint) return null;

  const headers = normalizeMcpHeaders(capability);
  const rawDefaultId = capability.defaultSandboxId ?? capability.default_sandbox_id;
  const defaultSandboxId = typeof rawDefaultId === 'string' && rawDefaultId.trim()
    ? rawDefaultId.trim()
    : null;

  const rawFeatures = capability.allowedFeatures ?? capability.allowed_features;
  const allowedFeatures = Array.isArray(rawFeatures)
    ? rawFeatures.filter(f => typeof f === 'string' && f.trim().length > 0).map(f => f.trim())
    : [];

  const rawBounds = capability.computeBounds ?? capability.compute_bounds;
  const computeBounds = {};
  if (rawBounds && typeof rawBounds === 'object') {
    if (rawBounds.cpu !== undefined && rawBounds.cpu !== null) {
      computeBounds.cpu = rawBounds.cpu;
    }
    if (rawBounds.memory !== undefined && rawBounds.memory !== null) {
      computeBounds.memory = String(rawBounds.memory).trim();
    }
    const maxConcurrent = rawBounds.maxConcurrent ?? rawBounds.max_concurrent;
    if (maxConcurrent !== undefined && maxConcurrent !== null) {
      computeBounds.maxConcurrent = maxConcurrent;
    }
  }

  const requestedTools = Array.isArray(capability.tools)
    ? capability.tools.filter(tool => SANDBOX_TOOLS.includes(tool))
    : [...SANDBOX_TOOLS];

  return {
    endpoint,
    url: endpoint,
    ...(headers ? { headers } : {}),
    ...(defaultSandboxId ? { defaultSandboxId } : {}),
    allowedFeatures,
    computeBounds,
    tools: requestedTools.length > 0 ? requestedTools : [...SANDBOX_TOOLS],
    capabilityTools: [...SANDBOX_CAPABILITY_TOOLS],
    isCapability: true,
  };
}

function renderSandboxComputeSkill(capability) {
  const featuresList = capability.allowedFeatures.length > 0
    ? capability.allowedFeatures.map(f => `- \`${f}\``).join('\n')
    : '- (default runtime)';

  const boundsLines = [];
  if (capability.computeBounds.cpu !== undefined) {
    boundsLines.push(`- **cpu**: ${capability.computeBounds.cpu}`);
  }
  if (capability.computeBounds.memory !== undefined) {
    boundsLines.push(`- **memory**: ${capability.computeBounds.memory}`);
  }
  if (capability.computeBounds.maxConcurrent !== undefined) {
    boundsLines.push(`- **max_concurrent**: ${capability.computeBounds.maxConcurrent}`);
  }
  if (boundsLines.length === 0) {
    boundsLines.push('- Managed by session policy');
  }

  const defaultSandboxSection = capability.defaultSandboxId
    ? `\n## Default Sandbox\n\n- **default_sandbox_id**: \`${capability.defaultSandboxId}\`\n- Native workspace tools (\`bash\`, \`read\`, \`write\`, \`edit\`) target this sandbox by default.\n`
    : '';

  return [
    '---',
    'name: sandbox-compute',
    'description: Session sandbox compute capability bounds, allowed features, and unified MCP tools.',
    '---',
    '',
    '# Sandbox Compute Capability',
    '',
    'All shell commands, file operations, and additional sandboxes run through the unified `sandbox` MCP capability.',
    defaultSandboxSection.trimEnd(),
    '',
    '## Allowed Features',
    '',
    featuresList,
    '',
    '## Compute Bounds',
    '',
    ...boundsLines,
    '',
    '## Available Tools',
    '',
    '- `create_sandbox`: Start an interactive or one-shot sandbox (`command`, `ref`, optional `name`, `features`, `resources`, `priority`, `artifacts`, `supersede_key`, `wait_seconds`).',
    '- `list_sandboxes`: List active and recent sandboxes belonging to this session.',
    '- `cancel_sandbox`: Cancel or destroy a queued or running sandbox.',
    '- `exec`: Run a command inside an interactive sandbox.',
    '- `read_file`: Read a file from an interactive sandbox workspace.',
    '- `write_file`: Write or edit a file in an interactive sandbox workspace.',
    '- `wait_sandbox`: Block until one or more sandboxes reach a terminal state.',
    '- `sandbox_logs`: Read live or completed output from a sandbox (supports `tail`, `offset`, and `until`).',
    '- `read_sandbox_artifact`: Read a file captured from a sandbox\'s declared `artifacts` before teardown.',
    '',
  ].join('\n');
}

function normalizeMcpHeaders(entry) {
  const headers = {};
  if (entry && typeof entry === 'object' && entry.headers && typeof entry.headers === 'object') {
    for (const [k, v] of Object.entries(entry.headers)) {
      if (typeof k === 'string' && k.trim() && typeof v === 'string' && v.trim()) {
        headers[k.trim()] = v.trim();
      }
    }
  }
  if (entry && typeof entry === 'object' && typeof entry.token === 'string' && entry.token.trim().length > 0) {
    headers.Authorization = `Bearer ${entry.token.trim()}`;
  }
  return Object.keys(headers).length > 0 ? headers : null;
}

function normalizeMcpEndpoint(mcp) {
  if (!mcp) return null;
  if (typeof mcp === 'string' && mcp.trim().length > 0) {
    return {
      servers: {
        mcp_gateway: { url: mcp.trim(), toolkits: [] },
      },
      toolkits: [],
    };
  }
  if (typeof mcp !== 'object') return null;

  // Shape 0: Array of toolkit entries [{ name, url, token? }]
  if (Array.isArray(mcp)) {
    const servers = {};
    const toolkits = [];
    for (const entry of mcp) {
      if (!entry || typeof entry !== 'object') continue;
      const name = typeof entry.name === 'string' ? entry.name.trim() : '';
      if (!name || !SAFE_SEGMENT.test(name)) {
        throw new Error(`Invalid MCP toolkit name: ${entry.name}`);
      }
      const url = typeof entry.url === 'string' ? entry.url.trim() : '';
      if (!url) continue;
      const headers = normalizeMcpHeaders(entry);
      servers[name] = {
        url,
        ...(headers ? { headers } : {}),
      };
      toolkits.push(name);
    }
    if (toolkits.length === 0) return null;
    return { servers, toolkits };
  }

  // Shape 1: { url, toolkits: [...] }
  if (typeof mcp.url === 'string') {
    const url = mcp.url.trim();
    if (!url) return null;
    const headers = normalizeMcpHeaders(mcp);
    if (Array.isArray(mcp.toolkits)) {
      const toolkits = mcp.toolkits.filter(t => typeof t === 'string' && t.trim().length > 0).map(t => t.trim());
      if (toolkits.length === 0) return null;
      return {
        servers: {
          mcp_gateway: { url, toolkits, ...(headers ? { headers } : {}) },
        },
        toolkits,
      };
    }
    return {
      servers: {
        mcp_gateway: { url, toolkits: [], ...(headers ? { headers } : {}) },
      },
      toolkits: [],
    };
  }

  // Shape 2: Record<toolkitName, { url, token?, headers?, ... } | string>
  const servers = {};
  const toolkits = [];
  for (const [name, entry] of Object.entries(mcp)) {
    if (!SAFE_SEGMENT.test(name)) {
      throw new Error(`Invalid MCP toolkit name: ${name}`);
    }
    const url = typeof entry === 'string'
      ? entry.trim()
      : (entry && typeof entry === 'object' && typeof entry.url === 'string' ? entry.url.trim() : '');
    if (!url) continue;
    const headers = normalizeMcpHeaders(entry);
    servers[name] = {
      url,
      ...(headers ? { headers } : {}),
    };
    toolkits.push(name);
  }
  if (toolkits.length === 0) return null;
  return { servers, toolkits };
}

function normalizeSkills(skills) {
  if (!skills) return [];
  const normalized = [];
  if (Array.isArray(skills)) {
    for (const skill of skills) {
      if (!skill || typeof skill !== 'object' || typeof skill.name !== 'string') {
        throw new Error('Each skill entry must be an object with a name');
      }
      if (!SAFE_SEGMENT.test(skill.name)) {
        throw new Error(`Invalid skill name: ${skill.name}`);
      }
      const files = {};
      if (typeof skill.content === 'string') {
        files['SKILL.md'] = skill.content;
      }
      if (skill.files && typeof skill.files === 'object') {
        for (const [fileName, fileContent] of Object.entries(skill.files)) {
          const safePath = assertSafeRelativePath(fileName, `skill file in ${skill.name}`);
          files[safePath] = String(fileContent);
        }
      }
      if (Object.keys(files).length === 0) {
        files['SKILL.md'] = '';
      }
      normalized.push({ name: skill.name, files });
    }
    return normalized;
  }

  if (typeof skills === 'object') {
    for (const [name, content] of Object.entries(skills)) {
      if (!SAFE_SEGMENT.test(name)) {
        throw new Error(`Invalid skill name: ${name}`);
      }
      normalized.push({
        name,
        files: { 'SKILL.md': String(content) },
      });
    }
    return normalized;
  }

  throw new Error('Template skills must be an array or object map');
}

function writeReadOnlyFile(filePath, content) {
  writeFileSync(filePath, content, { encoding: 'utf8', mode: 0o644 });
  chmodSync(filePath, 0o444);
}

function materializeSkillsDir(rootDir, skillsRelDir, skills) {
  const skillsDir = join(rootDir, skillsRelDir);
  assertConfinedPath(rootDir, skillsDir);
  mkdirSync(skillsDir, { recursive: true, mode: 0o755 });

  const dirsToLock = [];
  for (const skill of skills) {
    const skillDir = join(skillsDir, skill.name);
    assertConfinedPath(rootDir, skillDir);
    mkdirSync(skillDir, { recursive: true, mode: 0o755 });

    const subdirs = new Set();
    for (const [relFile, content] of Object.entries(skill.files)) {
      const destFile = join(skillDir, relFile);
      assertConfinedPath(skillDir, destFile);
      const relParts = relFile.split(sep);
      if (relParts.length > 1) {
        let cursor = skillDir;
        for (let i = 0; i < relParts.length - 1; i += 1) {
          cursor = join(cursor, relParts[i]);
          mkdirSync(cursor, { recursive: true, mode: 0o755 });
          subdirs.add(cursor);
        }
      }
      writeReadOnlyFile(destFile, content);
    }

    // Lock deepest subdirectories first, then the skill directory.
    const sortedSubdirs = [...subdirs].sort((a, b) => b.length - a.length);
    for (const dir of sortedSubdirs) {
      chmodSync(dir, 0o555);
    }
    dirsToLock.push(skillDir);
  }

  for (const dir of dirsToLock) {
    chmodSync(dir, 0o555);
  }
  chmodSync(skillsDir, 0o555);
  return skillsDir;
}

function tomlString(value) {
  return JSON.stringify(String(value));
}

function buildCodexToml({ model, sandbox, mcp, agentsRelPath, skillsRelDir }) {
  const lines = [
    '# Materialized by agent-plane harness adapter',
    'approval_policy = "never"',
    'sandbox_mode = "disabled"',
    'local_shell = false',
    `instructions_file = ${tomlString(agentsRelPath)}`,
    `skills_dir = ${tomlString(skillsRelDir)}`,
    '',
    '[model_provider]',
    'name = "agent-plane"',
    `base_url = ${tomlString(model.url)}`,
  ];
  if (model.modelId) {
    lines.push(`model = ${tomlString(model.modelId)}`);
  }

  if (sandbox) {
    const codexSandboxTools = sandbox.isCapability
      ? [...sandbox.tools, ...sandbox.capabilityTools]
      : sandbox.tools;
    lines.push(
      '',
      '[mcp_servers.sandbox]',
      'transport = "http"',
      `url = ${tomlString(sandbox.url)}`,
      `enabled_tools = [${codexSandboxTools.map(tomlString).join(', ')}]`,
    );
    if (sandbox.defaultSandboxId) {
      lines.push(`default_sandbox_id = ${tomlString(sandbox.defaultSandboxId)}`);
    }
    if (sandbox.headers && Object.keys(sandbox.headers).length > 0) {
      const pairs = Object.entries(sandbox.headers)
        .map(([k, v]) => `${tomlString(k)} = ${tomlString(v)}`)
        .join(', ');
      lines.push(`http_headers = { ${pairs} }`);
    }
  }

  if (mcp) {
    for (const [serverName, server] of Object.entries(mcp.servers)) {
      if (serverName === 'sandbox' && sandbox) continue;
      lines.push(
        '',
        `[mcp_servers.${serverName}]`,
        'transport = "http"',
        `url = ${tomlString(server.url)}`,
      );
      if (server.headers && Object.keys(server.headers).length > 0) {
        const pairs = Object.entries(server.headers)
          .map(([k, v]) => `${tomlString(k)} = ${tomlString(v)}`)
          .join(', ');
        lines.push(`http_headers = { ${pairs} }`);
      }
      if (Array.isArray(server.toolkits) && server.toolkits.length > 0) {
        lines.push(`toolkits = [${server.toolkits.map(tomlString).join(', ')}]`);
      }
    }
  }

  return `${lines.join('\n')}\n`;
}

/**
 * Materializes a template's instructions (AGENTS.md), read-only skills, and gateway endpoints
 * into the target harness's config layout inside a confined directory.
 */
export function materializeHarnessConfig({
  harness,
  targetDir,
  template,
  mcpToolkits,
  sandboxEndpoint,
  sandboxCapability,
}) {
  if (!SUPPORTED_HARNESSES.includes(harness)) {
    throw new Error(`Unsupported harness "${harness}". Expected one of: ${SUPPORTED_HARNESSES.join(', ')}`);
  }
  if (typeof targetDir !== 'string' || targetDir.trim().length === 0) {
    throw new Error('targetDir must be a non-empty directory path');
  }
  if (!template || typeof template !== 'object') {
    throw new Error('template must be an object');
  }

  const rootDir = resolve(targetDir);
  mkdirSync(rootDir, { recursive: true, mode: 0o755 });

  const endpoints = template.endpoints ?? {};
  const model = normalizeModelEndpoint(endpoints.model);
  const rawCapability = sandboxCapability !== undefined
    ? sandboxCapability
    : (template.sandboxCapability !== undefined ? template.sandboxCapability : endpoints.sandboxCapability);
  const capability = normalizeSandboxCapability(rawCapability);
  const rawSandbox = sandboxEndpoint !== undefined
    ? sandboxEndpoint
    : (template.sandboxEndpoint !== undefined ? template.sandboxEndpoint : endpoints.sandbox);
  const sandbox = capability ?? normalizeSandboxEndpoint(rawSandbox);
  const rawMcp = mcpToolkits !== undefined
    ? mcpToolkits
    : (template.mcpToolkits !== undefined ? template.mcpToolkits : endpoints.mcp);
  const mcp = normalizeMcpEndpoint(rawMcp);
  const skills = normalizeSkills(template.skills);
  if (capability) {
    const filtered = skills.filter(s => s.name !== 'sandbox-compute');
    filtered.push({
      name: 'sandbox-compute',
      files: { 'SKILL.md': renderSandboxComputeSkill(capability) },
    });
    skills.splice(0, skills.length, ...filtered);
  }
  const instructions = typeof template.instructions === 'string'
    ? template.instructions
    : (typeof template.agentsMd === 'string' ? template.agentsMd : '');

  // Always write AGENTS.md read-only (0444) inside the confined root.
  const agentsPath = join(rootDir, 'AGENTS.md');
  writeReadOnlyFile(agentsPath, instructions);

  const configFiles = [];
  const enabledTools = sandbox ? [...sandbox.tools] : [];
  const baseMcpServers = mcp ? { ...mcp.servers } : {};
  const baseMcpToolkits = mcp ? [...mcp.toolkits] : [];
  if (capability) {
    baseMcpServers.sandbox = {
      url: capability.endpoint,
      ...(capability.headers ? { headers: capability.headers } : {}),
    };
    if (!baseMcpToolkits.includes('sandbox')) {
      baseMcpToolkits.push('sandbox');
    }
  }
  const effectiveMcp = Object.keys(baseMcpServers).length > 0
    ? { servers: baseMcpServers, toolkits: baseMcpToolkits }
    : null;
  const mcpServerNames = effectiveMcp ? Object.keys(effectiveMcp.servers) : [];
  let skillsDir;

  const sandboxConfigObj = sandbox
    ? {
        url: sandbox.url,
        tools: sandbox.tools,
        ...(sandbox.defaultSandboxId ? { defaultSandboxId: sandbox.defaultSandboxId } : {}),
        ...(sandbox.headers ? { headers: sandbox.headers } : {}),
      }
    : null;

  if (harness === 'pi') {
    const piDir = join(rootDir, 'pi');
    mkdirSync(piDir, { recursive: true, mode: 0o755 });
    skillsDir = materializeSkillsDir(rootDir, 'skills', skills);

    const piConfig = {
      harness: 'pi',
      agentsFile: 'AGENTS.md',
      skillsDir: 'skills',
      builtinTools: false,
      localExecution: false,
      model: {
        provider: 'agent-plane',
        baseUrl: model.url,
        ...(model.modelId ? { modelId: model.modelId } : {}),
      },
      tools: enabledTools,
      ...(sandboxConfigObj ? { sandbox: sandboxConfigObj } : {}),
      ...(effectiveMcp ? { mcp: { servers: effectiveMcp.servers, toolkits: effectiveMcp.toolkits } } : {}),
    };
    const configPath = join(piDir, 'config.json');
    writeFileSync(configPath, `${JSON.stringify(piConfig, null, 2)}\n`, 'utf8');
    configFiles.push(configPath);
  } else if (harness === 'claude') {
    const claudeDir = join(rootDir, '.claude');
    mkdirSync(claudeDir, { recursive: true, mode: 0o755 });
    skillsDir = materializeSkillsDir(rootDir, join('.claude', 'skills'), skills);

    const mcpServers = {};
    const allowedTools = [];
    if (sandbox) {
      mcpServers.sandbox = {
        type: 'http',
        url: sandbox.url,
        ...(sandbox.headers ? { headers: sandbox.headers } : {}),
        ...(sandbox.defaultSandboxId ? { defaultSandboxId: sandbox.defaultSandboxId } : {}),
      };
      for (const tool of sandbox.tools) {
        allowedTools.push(`mcp__sandbox__${tool}`);
      }
      if (sandbox.isCapability) {
        for (const tool of sandbox.capabilityTools) {
          allowedTools.push(`mcp__sandbox__${tool}`);
        }
      }
    }
    if (mcp) {
      for (const [serverName, server] of Object.entries(mcp.servers)) {
        if (serverName === 'sandbox' && sandbox) continue;
        mcpServers[serverName] = {
          type: 'http',
          url: server.url,
          ...(server.headers ? { headers: server.headers } : {}),
          ...(Array.isArray(server.toolkits) && server.toolkits.length > 0 ? { toolkits: server.toolkits } : {}),
        };
      }
    }

    const mcpPath = join(claudeDir, 'mcp.json');
    writeFileSync(mcpPath, `${JSON.stringify({ mcpServers }, null, 2)}\n`, 'utf8');
    configFiles.push(mcpPath);

    const settings = {
      harness: 'claude',
      agentsFile: 'AGENTS.md',
      skillsDir: '.claude/skills',
      disableBuiltinTools: true,
      strictMcpConfig: true,
      allowedTools,
      env: {
        ANTHROPIC_BASE_URL: model.url,
        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
        ...(sandbox?.defaultSandboxId ? { AP_DEFAULT_SANDBOX_ID: sandbox.defaultSandboxId } : {}),
      },
      ...(model.modelId ? { model: model.modelId } : {}),
    };
    const settingsPath = join(claudeDir, 'settings.json');
    writeFileSync(settingsPath, `${JSON.stringify(settings, null, 2)}\n`, 'utf8');
    configFiles.push(settingsPath);
  } else if (harness === 'codex') {
    const codexDir = join(rootDir, '.codex');
    mkdirSync(codexDir, { recursive: true, mode: 0o755 });
    skillsDir = materializeSkillsDir(rootDir, join('.agents', 'skills'), skills);

    const tomlPath = join(codexDir, 'config.toml');
    const toml = buildCodexToml({
      model,
      sandbox,
      mcp,
      agentsRelPath: 'AGENTS.md',
      skillsRelDir: '.agents/skills',
    });
    writeFileSync(tomlPath, toml, 'utf8');
    configFiles.push(tomlPath);
  } else if (harness === 'agy') {
    const agyDir = join(rootDir, '.agy');
    mkdirSync(agyDir, { recursive: true, mode: 0o755 });
    skillsDir = materializeSkillsDir(rootDir, join('.agy', 'skills'), skills);

    const agyConfig = {
      harness: 'agy',
      agentsFile: 'AGENTS.md',
      skillsDir: '.agy/skills',
      localToolsEnabled: false,
      model: {
        baseUrl: model.url,
        ...(model.modelId ? { modelId: model.modelId } : {}),
      },
      tools: enabledTools,
      ...(sandboxConfigObj ? { sandbox: sandboxConfigObj } : {}),
      ...(effectiveMcp ? { mcpServers: effectiveMcp.servers, toolkits: effectiveMcp.toolkits } : {}),
    };
    const configPath = join(agyDir, 'config.json');
    writeFileSync(configPath, `${JSON.stringify(agyConfig, null, 2)}\n`, 'utf8');
    configFiles.push(configPath);
  }

  return {
    harness,
    rootDir,
    agentsPath,
    skillsDir,
    configFiles,
    enabledTools,
    mcpServers: mcpServerNames,
    hasSandbox: Boolean(sandbox),
    hasMcp: Boolean(effectiveMcp),
    ...(sandbox?.defaultSandboxId ? { defaultSandboxId: sandbox.defaultSandboxId } : {}),
  };
}
