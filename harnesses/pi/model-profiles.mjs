export function modelApi(id, profile) {
  if (profile?.api === 'anthropic' || profile?.api === 'openai') return profile.api;
  return id.startsWith('claude-') ? 'anthropic' : 'openai';
}

export function modelDescriptor(id, profile, api = modelApi(id, profile)) {
  const input = Array.isArray(profile?.input)
    ? profile.input.filter(type => type === 'text' || type === 'image')
    : [];
  const positive = (value, fallback) => Number.isSafeInteger(value) && value > 0 ? value : fallback;
  const rate = value => Number.isFinite(value) && value >= 0 ? value : 0;
  const reasoning = profile?.reasoning !== false;
  const contextWindow = positive(profile?.context, 1_000_000);
  return {
    id, name: id, input: input.length ? input : ['text', 'image'], reasoning,
    cost: {
      input: rate(profile?.cost?.input), output: rate(profile?.cost?.output),
      cacheRead: rate(profile?.cost?.cache_read), cacheWrite: rate(profile?.cost?.cache_write),
    },
    contextWindow, maxTokens: Math.min(contextWindow, positive(profile?.output, 65_536)),
    ...(api === 'anthropic' && reasoning ? { compat: { forceAdaptiveThinking: true } } : {}),
  };
}
