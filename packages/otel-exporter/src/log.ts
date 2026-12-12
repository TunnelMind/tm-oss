// The receipts-log v2 write client: one COSE statement per POST, the same
// route and answer rules as the weather client (tunnelmind-data-api
// docs/LOG-V2-WRITE.md). No retry loop: a 429/503 is reported with its
// Retry-After so the caller decides; a 400 is a statement that will never be
// admitted as-is.

export interface LogConfig {
  /** Base URL, e.g. https://data.tunnelmind.ai (the route is /v2/log/entries). */
  url: string;
  token: string;
  timeoutMs?: number;
  fetcher?: typeof fetch;
  userAgent?: string;
}

export class LogError extends Error {
  constructor(public status: number, message: string, public retryAfter?: string) {
    super(message);
    this.name = 'LogError';
  }
}

export function logEntriesUrl(baseUrl: string): string {
  const u = new URL(baseUrl);
  const loopback = u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '[::1]';
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && loopback)) {
    throw new Error(`log: refusing ${u.protocol}//${u.hostname}: use https (http is allowed only for loopback tests)`);
  }
  if (u.username !== '' || u.password !== '') throw new Error('log: credentials in the log URL are not allowed');
  if (u.search !== '' || u.hash !== '') throw new Error('log: the log URL must not carry a query or fragment');
  return `${u.toString().replace(/\/$/, '')}/v2/log/entries`;
}

export interface LogPostResult {
  status: 'logged' | 'pending';
  entryId: string;
  /** Public log entry (JSON). This is the viewable link; see README: no hosted viewer exists. */
  url: string;
  leafIndex?: number;
  treeSize?: number;
}

const ENTRY_ID = /^[0-9a-f]{64}$/;

/** The log's Location header is used as the receipt link only when it is the
 *  configured log's own entry route; anything else (another origin, another
 *  path) is ignored and the computed URL is reported instead. */
export function trustedLocation(location: string | undefined, endpoint: string): string | undefined {
  if (location === undefined) return undefined;
  try {
    const base = new URL(endpoint);
    const u = new URL(location, base);
    if (u.origin !== base.origin || u.username !== '' || u.password !== '') return undefined;
    if (!u.pathname.startsWith('/v2/log/entries/') || !ENTRY_ID.test(u.pathname.slice('/v2/log/entries/'.length))) return undefined;
    return `${u.origin}${u.pathname}`;
  } catch {
    return undefined;
  }
}

export async function postStatement(statement: Uint8Array, entryId: string, cfg: LogConfig): Promise<LogPostResult> {
  const endpoint = logEntriesUrl(cfg.url);
  const fetchFn = cfg.fetcher ?? fetch;
  let res: Response;
  try {
    res = await fetchFn(endpoint, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${cfg.token}`,
        'content-type': 'application/cose',
        accept: 'application/json',
        'user-agent': cfg.userAgent ?? 'tunnelmind-otel-exporter/0.1',
      },
      body: Buffer.from(statement),
      signal: AbortSignal.timeout(cfg.timeoutMs ?? 10_000),
      redirect: 'error',
    });
  } catch (e) {
    throw new LogError(0, `log: POST ${endpoint} failed: ${(e as Error).message}`);
  }
  const text = (await res.text()).slice(0, 64 * 1024);
  let body: unknown = null;
  try { body = text === '' ? null : JSON.parse(text); } catch { /* non-JSON error body */ }
  const data = (body as { data?: Record<string, unknown> } | null)?.data;
  const location = trustedLocation(res.headers.get('location') ?? undefined, endpoint);
  const fallbackUrl = `${endpoint}/${entryId}`;
  if (res.status === 201) {
    const id = typeof data?.entry_id === 'string' && ENTRY_ID.test(data.entry_id) ? data.entry_id : entryId;
    const out: LogPostResult = { status: 'logged', entryId: id, url: location ?? `${endpoint}/${id}` };
    if (typeof data?.leaf_index === 'number') out.leafIndex = data.leaf_index;
    if (typeof data?.tree_size === 'number') out.treeSize = data.tree_size;
    return out;
  }
  if (res.status === 202) {
    return { status: 'pending', entryId, url: location ?? fallbackUrl };
  }
  const reason = typeof (body as { reason?: unknown } | null)?.reason === 'string'
    ? (body as { reason: string }).reason
    : typeof (body as { error?: unknown } | null)?.error === 'string'
      ? (body as { error: string }).error
      : text.slice(0, 200) || res.statusText;
  const retryAfter = res.headers.get('retry-after') ?? undefined;
  throw new LogError(res.status, `log: ${res.status} ${reason}`, retryAfter);
}