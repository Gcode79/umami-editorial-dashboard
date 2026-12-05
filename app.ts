import crypto from 'node:crypto';
import net from 'node:net';
import express, { type Request, type Response } from 'express';


const DEFAULT_UMAMI_URL = 'https://umami-jet-alpha.vercel.app';

function isPrivateOrLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (lower === 'localhost' || lower.endsWith('.localhost') || lower.endsWith('.local')) {
    return true;
  }
  const ipVersion = net.isIP(lower);
  if (ipVersion === 4) {
    const parts = lower.split('.').map(Number);
    if (parts[0] === 127 || parts[0] === 10 || parts[0] === 0) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    return false;
  }
  if (ipVersion === 6) {
    if (lower === '::1' || lower === '::' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80:')) {
      return true;
    }
  }
  return false;
}

function resolveAllowedUmamiBaseUrl(): string {
  const raw = (process.env.UMAMI_BASE_URL || DEFAULT_UMAMI_URL).trim();
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:' || isPrivateOrLoopbackHost(parsed.hostname)) {
      return DEFAULT_UMAMI_URL;
    }
    return parsed.origin;
  } catch {
    return DEFAULT_UMAMI_URL;
  }
}

export const UMAMI_BASE_URL = resolveAllowedUmamiBaseUrl();

interface SessionEntry {
  umamiToken: string;
  username: string;
  expiresAt: number;
}

const SESSION_TTL_MS = 4 * 60 * 60 * 1000;
const MAX_SESSIONS = 250;
const sessions = new Map<string, SessionEntry>();

const LOGIN_WINDOW_MS = 5 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 20;
const loginAttempts = new Map<string, { count: number; resetAt: number }>();

let envAuthCache: { token: string; expiresAt: number } | null = null;

function pruneSessions(): void {
  const now = Date.now();
  for (const [key, entry] of sessions.entries()) {
    if (entry.expiresAt <= now) {
      sessions.delete(key);
    }
  }
}

function checkLoginRateLimit(key: string): boolean {
  const now = Date.now();
  const entry = loginAttempts.get(key);
  if (!entry || entry.resetAt <= now) {
    loginAttempts.set(key, { count: 1, resetAt: now + LOGIN_WINDOW_MS });
    return true;
  }
  if (entry.count >= MAX_LOGIN_ATTEMPTS) return false;
  entry.count += 1;
  return true;
}

function extractBearer(req: Request): string | null {
  const auth = req.header('authorization');
  if (!auth || !auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7).trim();
  return token.length >= 32 && token.length <= 128 ? token : null;
}

async function loginUpstreamUmami(username: string, password: string): Promise<{ token: string; username: string }> {
  const res = await fetch(`${UMAMI_BASE_URL}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ username, password }),
    redirect: 'error',
    signal: AbortSignal.timeout(12000),
  });
  if (!res.ok) {
    throw new Error(res.status === 401 ? 'Invalid Umami username or password.' : `Umami authentication failed (${res.status}).`);
  }
  const data = (await res.json()) as { token?: string; user?: { username?: string } };
  if (!data?.token || typeof data.token !== 'string') {
    throw new Error('Unexpected response from Umami authentication endpoint.');
  }
  return { token: data.token, username: data.user?.username || username };
}

async function resolveUpstreamToken(req: Request): Promise<{ token: string; mode: 'session' | 'env'; username: string } | null> {
  pruneSessions();
  const bearer = extractBearer(req);
  if (bearer) {
    const entry = sessions.get(bearer);
    if (entry && entry.expiresAt > Date.now()) {
      return { token: entry.umamiToken, mode: 'session', username: entry.username };
    }
  }

  // Fail closed (security remediation 2026-12-03): shared-credential
  // fallbacks hand every reachable visitor the server's Umami access.
  // They run only under an explicit intentional-public opt-in.
  if ((process.env.UMAMI_ALLOW_SHARED_FALLBACK || '').trim() !== 'true') {
    return null;
  }

  const staticToken = (process.env.UMAMI_API_TOKEN || '').trim();
  if (staticToken) {
    return { token: staticToken, mode: 'env', username: 'Server API Token' };
  }

  const envUser = (process.env.UMAMI_USERNAME || '').trim();
  const envPass = (process.env.UMAMI_PASSWORD || '').trim();
  if (envUser && envPass) {
    if (envAuthCache && envAuthCache.expiresAt > Date.now()) {
      return { token: envAuthCache.token, mode: 'env', username: envUser };
    }
    try {
      const result = await loginUpstreamUmami(envUser, envPass);
      envAuthCache = { token: result.token, expiresAt: Date.now() + 55 * 60 * 1000 };
      return { token: result.token, mode: 'env', username: result.username };
    } catch {
      return null;
    }
  }

  return null;
}

async function umamiGet<T>(apiPath: string, token: string): Promise<T> {
  const res = await fetch(`${UMAMI_BASE_URL}${apiPath}`, {
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/json',
    },
    redirect: 'error',
    signal: AbortSignal.timeout(12000),
  });
  if (!res.ok) {
    const err = new Error(`Umami API returned ${res.status}`);
    (err as Error & { status?: number }).status = res.status;
    throw err;
  }
  return (await res.json()) as T;
}

function readStatPair(stats: Record<string, unknown>, key: string): { value: number; prev: number } {
  const raw = stats?.[key];
  if (typeof raw === 'number') {
    const comp = stats?.comparison as Record<string, unknown> | undefined;
    const prevRaw = comp?.[key];
    return { value: raw, prev: typeof prevRaw === 'number' ? prevRaw : 0 };
  }
  if (raw && typeof raw === 'object') {
    const obj = raw as { value?: unknown; prev?: unknown };
    return {
      value: typeof obj.value === 'number' ? obj.value : 0,
      prev: typeof obj.prev === 'number' ? obj.prev : 0,
    };
  }
  return { value: 0, prev: 0 };
}

function extractList<T>(payload: unknown): T[] {
  if (Array.isArray(payload)) return payload as T[];
  if (payload && typeof payload === 'object' && Array.isArray((payload as { data?: unknown }).data)) {
    return (payload as { data: T[] }).data;
  }
  return [];
}

function computeWindow(range: string): { startAt: number; endAt: number; unit: string } {
  const endAt = Date.now();
  const dayMs = 24 * 60 * 60 * 1000;
  if (range === '30d') return { startAt: endAt - 30 * dayMs, endAt, unit: 'day' };
  if (range === '90d') return { startAt: endAt - 90 * dayMs, endAt, unit: 'day' };
  return { startAt: endAt - 365 * dayMs, endAt, unit: 'month' };
}

const VALID_WEBSITE_ID = /^[a-zA-Z0-9_-]{1,64}$/;

export function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '16kb' }));

  app.use('/api/umami', (_req: Request, res: Response, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  app.get('/api/umami/status', async (req: Request, res: Response) => {
    const auth = await resolveUpstreamToken(req);
    const hasEnvConfig = Boolean(
      (process.env.UMAMI_API_TOKEN || '').trim() ||
      ((process.env.UMAMI_USERNAME || '').trim() && (process.env.UMAMI_PASSWORD || '').trim())
    );
    res.json({
      baseUrl: UMAMI_BASE_URL,
      connected: Boolean(auth),
      mode: auth ? auth.mode : 'unauthenticated',
      username: auth ? auth.username : null,
      hasEnvConfig,
    });
  });

  app.post('/api/umami/auth/login', async (req: Request, res: Response) => {
    const clientKey = req.ip || 'local';
    if (!checkLoginRateLimit(clientKey)) {
      res.status(429).json({ error: 'Too many sign-in attempts. Please wait a few minutes and try again.' });
      return;
    }

    const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!username || !password || username.length > 128 || password.length > 256) {
      res.status(400).json({ error: 'Please enter a valid Umami username and password.' });
      return;
    }

    try {
      const { token, username: resolvedUser } = await loginUpstreamUmami(username, password);
      pruneSessions();
      if (sessions.size >= MAX_SESSIONS) {
        const oldestKey = sessions.keys().next().value;
        if (oldestKey) sessions.delete(oldestKey);
      }
      const sessionToken = crypto.randomBytes(32).toString('hex');
      sessions.set(sessionToken, {
        umamiToken: token,
        username: resolvedUser,
        expiresAt: Date.now() + SESSION_TTL_MS,
      });
      res.json({
        sessionToken,
        user: { username: resolvedUser },
        baseUrl: UMAMI_BASE_URL,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to connect to Umami.';
      res.status(401).json({ error: msg });
    }
  });

  app.post('/api/umami/auth/logout', (req: Request, res: Response) => {
    const bearer = extractBearer(req);
    if (bearer) sessions.delete(bearer);
    res.json({ ok: true });
  });

  app.get('/api/umami/websites', async (req: Request, res: Response) => {
    const auth = await resolveUpstreamToken(req);
    if (!auth) {
      res.status(401).json({ error: 'Not connected to Umami.' });
      return;
    }
    try {
      const raw = await umamiGet<unknown>('/api/websites?pageSize=50', auth.token);
      const list = extractList<{ id?: string; name?: string; domain?: string; shareId?: string | null }>(raw)
        .filter((w) => typeof w.id === 'string' && VALID_WEBSITE_ID.test(w.id))
        .map((w) => ({
          id: w.id as string,
          name: typeof w.name === 'string' ? w.name : 'Website',
          domain: typeof w.domain === 'string' ? w.domain : '',
          shareId: typeof w.shareId === 'string' ? w.shareId : null,
        }));
      res.json({ websites: list, baseUrl: UMAMI_BASE_URL });
    } catch (err) {
      const status = (err as Error & { status?: number }).status === 401 ? 401 : 502;
      res.status(status).json({ error: 'Could not load websites from Umami.' });
    }
  });

  app.get('/api/umami/overview', async (req: Request, res: Response) => {
    const auth = await resolveUpstreamToken(req);
    if (!auth) {
      res.status(401).json({ error: 'Not connected to Umami.' });
      return;
    }

    const websiteId = typeof req.query.websiteId === 'string' ? req.query.websiteId.trim() : '';
    const range = typeof req.query.range === 'string' && ['30d', '90d', '12m'].includes(req.query.range)
      ? req.query.range
      : '30d';

    if (!VALID_WEBSITE_ID.test(websiteId)) {
      res.status(400).json({ error: 'Invalid website identifier.' });
      return;
    }

    const { startAt, endAt, unit } = computeWindow(range);
    const idEnc = encodeURIComponent(websiteId);
    const qs = `startAt=${startAt}&endAt=${endAt}`;

    async function fetchMetric(metricType: string, fallbackType?: string): Promise<Array<{ x: string; y: number }>> {
      try {
        const raw = await umamiGet<unknown>(`/api/websites/${idEnc}/metrics?${qs}&type=${encodeURIComponent(metricType)}&limit=16`, auth!.token);
        const list = extractList<{ x?: unknown; y?: unknown }>(raw);
        if (list.length > 0 || !fallbackType) {
          return list
            .filter((r) => typeof r.y === 'number')
            .map((r) => ({ x: String(r.x ?? '(direct)'), y: Number(r.y) }));
        }
      } catch {
        if (!fallbackType) return [];
      }
      if (fallbackType) {
        try {
          const raw = await umamiGet<unknown>(`/api/websites/${idEnc}/metrics?${qs}&type=${encodeURIComponent(fallbackType)}&limit=16`, auth!.token);
          return extractList<{ x?: unknown; y?: unknown }>(raw)
            .filter((r) => typeof r.y === 'number')
            .map((r) => ({ x: String(r.x ?? '(direct)'), y: Number(r.y) }));
        } catch {
          return [];
        }
      }
      return [];
    }

    try {
      const [statsRaw, activeRaw, pvRaw, urls, referrers, countries, devices, events] = await Promise.all([
        umamiGet<Record<string, unknown>>(`/api/websites/${idEnc}/stats?${qs}`, auth.token),
        umamiGet<unknown>(`/api/websites/${idEnc}/active`, auth.token).catch(() => ({ visitors: 0 })),
        umamiGet<unknown>(`/api/websites/${idEnc}/pageviews?${qs}&unit=${unit}&timezone=UTC`, auth.token).catch(() => ({ pageviews: [], sessions: [] })),
        fetchMetric('path', 'url'),
        fetchMetric('referrer'),
        fetchMetric('country'),
        fetchMetric('device'),
        fetchMetric('event'),
      ]);

      const pageviews = readStatPair(statsRaw, 'pageviews');
      const visitors = readStatPair(statsRaw, 'visitors');
      const visits = readStatPair(statsRaw, 'visits');
      const bounces = readStatPair(statsRaw, 'bounces');
      const totaltime = readStatPair(statsRaw, 'totaltime');

      let activeVisitors = 0;
      if (activeRaw && typeof activeRaw === 'object') {
        if (Array.isArray(activeRaw) && activeRaw[0] && typeof (activeRaw[0] as { x?: unknown }).x === 'number') {
          activeVisitors = (activeRaw[0] as { x: number }).x;
        } else if (typeof (activeRaw as { visitors?: unknown }).visitors === 'number') {
          activeVisitors = (activeRaw as { visitors: number }).visitors;
        }
      }

      const pvObj = (pvRaw && typeof pvRaw === 'object' ? pvRaw : {}) as {
        pageviews?: Array<{ x: string; y: number }>;
        sessions?: Array<{ x: string; y: number }>;
      };

      res.json({
        websiteId,
        range,
        baseUrl: UMAMI_BASE_URL,
        activeVisitors,
        stats: { pageviews, visitors, visits, bounces, totaltime },
        series: {
          pageviews: Array.isArray(pvObj.pageviews) ? pvObj.pageviews : [],
          sessions: Array.isArray(pvObj.sessions) ? pvObj.sessions : [],
        },
        metrics: { urls, referrers, countries, devices, events },
      });
    } catch (err) {
      const status = (err as Error & { status?: number }).status === 401 ? 401 : 502;
      res.status(status).json({ error: 'Could not fetch live analytics from Umami.' });
    }
  });

  return app;
}
