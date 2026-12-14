// Client for the /api/v1 endpoints. Only ciphertext and the tokens the
// server issued ever go over the wire.

import { apiURL } from './config.ts';

const ID = /^[0-9a-f]{32}$/;
const TOKEN = /^[A-Za-z0-9_-]{43}$/;

/**
 * Size of each upload request. The server accepts up to 8 MiB and requires
 * at least 4 MiB for every chunk but the last.
 */
export const UPLOAD_CHUNK = 4 * 1024 * 1024;
export const MAX_BURN_READS = 1000;

/** Deadlines, so a server that stops answering cannot leave the page waiting forever. */
const REQUEST_MS = 60_000;
const CHUNK_MS = 6 * 60_000; // the server allows a chunk 5 minutes
const JSON_BYTES = 128 * 1024;
const COMMENTS_JSON_BYTES = 9 * 1024 * 1024;
const COMMENTS_MS = 6 * 60_000; // the server allows a full discussion (about 9 MB) about 5.5 minutes

const base: RequestInit = {
  credentials: 'omit',
  cache: 'no-store',
  redirect: 'error',
  referrerPolicy: 'no-referrer',
};

// Only application-defined error text can enter a trusted error banner.
// Unknown server text is replaced by its status, even on split deployments.
const API_ERRORS = new Set([
  "a burn-after-reading paste cannot have a discussion",
  "after must be a record index",
  "burn_token is required only for burn-after-reading pastes and must be 43 base64url characters",
  "chunk out of order",
  "chunk too large",
  "chunk too small: every chunk but the last must be at least 4 MiB",
  "comment too large",
  "comment too short",
  "comment_token must be 43 base64url characters",
  "content type must be application/json",
  "content type must be application/octet-stream",
  "could not read request body",
  "empty chunk",
  "expires_in must be one of 300, 1800, 3600, 10800, 43200, 86400, 259200, 604800",
  "expires_in must be one of 300, 1800, 3600, 10800, 43200, 86400, 259200, 604800, 2592000",
  "expires_in, burn_after_reading and total_size are required",
  "header not allowed",
  "internal error",
  "invalid JSON",
  "invalid chunk index",
  "invalid request",
  "invite_ttl must be one of 300, 900, 3600",
  "max_reads requires burn_after_reading and must be an integer from 1 to 1000",
  "method not allowed",
  "no room for more burner rooms right now",
  "not found",
  "origin not allowed",
  "paste busy, try again",
  "paste or storage capacity reached",
  "rate limited",
  "recipients requires burn_after_reading, no burn_token, max_reads or comment_token, and 2 to 20 entries, each a distinct 43-character base64url token with an optional max_reads from 1 to 1000",
  "request body too large",
  "server busy",
  "storage capacity reached",
  "this discussion is full",
  "this invite has expired",
  "this invite was already used or removed",
  "this link was revoked or has used all its opens",
  "this room has used all its places",
  "this room is full",
  "too many active downloads",
  "too many active uploads",
  "too many live burner rooms from this network",
  "too many unfinished uploads",
  "total_size is too small",
  "ttl must be one of 300, 900, 3600",
  "upload busy",
  "upload incomplete",
  "upload too slow",
  "wait must be 0 to 20",
  "waiting for the creator to let you in",
]);

export class ApiError extends Error {
  readonly status: number;
  readonly body: Record<string, unknown>;
  constructor(status: number, body: Record<string, unknown>) {
    super(typeof body['error'] === 'string' && API_ERRORS.has(body['error']) ? body['error'] : `HTTP ${status}`);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
  }
}

async function errorFrom(resp: Response, maxBytes = JSON_BYTES): Promise<ApiError> {
  let body: Record<string, unknown> = {};
  try {
    const v: unknown = await boundedJSON(resp, maxBytes);
    if (typeof v === 'object' && v !== null && !Array.isArray(v)) body = v as Record<string, unknown>;
  } catch {
    // not JSON
  }
  return new ApiError(resp.status, body);
}

export interface Created {
  id: string;
  uploadToken: string;
  deleteToken: string;
}

/** One separate recipient link at creation: its access token and open limit (null for none). */
export interface RecipientRequest {
  token: string;
  maxReads: number | null;
}

/**
 * Starts an upload. A comment token (derived from the key) enables a
 * discussion. Recipient links replace the single burn token: the paste can
 * then be opened only through one of them.
 */
export async function createPaste(expiresIn: number, burn: boolean, totalSize: number, commentToken: string | null, burnToken: string | null = null, maxReads = 1, recipients: readonly RecipientRequest[] | null = null): Promise<Created> {
  // Identical for every browser upload. No room ID, scheduled end or
  // attachment marker goes to the paste service.
  const body: Record<string, unknown> = { expires_in: expiresIn, expiry_from_upload: true, burn_after_reading: burn || recipients !== null, total_size: totalSize };
  if (recipients !== null) {
    body['recipients'] = recipients.map((r) => (r.maxReads === null ? { token: r.token } : { token: r.token, max_reads: r.maxReads }));
  } else {
    if (commentToken !== null) body['comment_token'] = commentToken;
    if (burnToken !== null) body['burn_token'] = burnToken;
    if (burn && maxReads !== 1) body['max_reads'] = maxReads;
  }
  const resp = await fetch(apiURL('/api/v1/pastes'), {
    ...base, signal: AbortSignal.timeout(REQUEST_MS),
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (resp.status !== 201) throw await errorFrom(resp);
  const v = (await boundedJSON(resp, JSON_BYTES)) as Record<string, unknown>;
  const { id, upload_token: up, delete_token: del } = v;
  if (typeof id !== 'string' || !ID.test(id) || typeof up !== 'string' || !TOKEN.test(up) || typeof del !== 'string' || !TOKEN.test(del)) {
    throw new Error('The server sent an invalid response.');
  }
  return { id, uploadToken: up, deleteToken: del };
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Uploads chunk n, retrying a few times on network errors, 429, 5xx and a
 * busy upload. If an earlier attempt was stored but its response was lost,
 * the server answers 409 with next_chunk = n + 1, which counts as success.
 */
export async function putChunk(id: string, n: number, uploadToken: string, data: Uint8Array<ArrayBuffer>, beforeAttempt?: () => void): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    beforeAttempt?.();
    let resp: Response | null = null;
    try {
      resp = await fetch(apiURL(`/api/v1/pastes/${id}/chunks/${n}`), {
        ...base, signal: AbortSignal.timeout(CHUNK_MS),
        method: 'PUT',
        headers: { 'Content-Type': 'application/octet-stream', 'Nullbin-Upload-Token': uploadToken },
        body: data,
      });
    } catch (e) {
      if (attempt >= 3) throw e;
    }
    if (resp?.status === 204) return;
    let busy = false;
    if (resp?.status === 409) {
      const err = await errorFrom(resp);
      if (attempt > 0 && err.body['next_chunk'] === n + 1) return;
      if (err.body['next_chunk'] !== undefined || attempt >= 3) throw err;
      busy = true; // another request for this upload is still running
    }
    // A full server (507) stays full for longer than the retries take.
    const retryable = busy || resp === null || resp.status === 429 || (resp.status >= 500 && resp.status !== 507);
    if (!retryable || attempt >= 3) throw resp ? await errorFrom(resp) : new Error('Upload failed.');
    const after = Number(resp?.headers.get('Retry-After'));
    await sleep(Number.isFinite(after) && after > 0 ? Math.min(after, 30) * 1000 : 1000 * 2 ** attempt);
  }
}

/**
 * Publishes a finished upload. A busy or rate-limited server is retried,
 * honouring Retry-After: giving up would throw away the whole upload.
 */
export async function finalizePaste(id: string, uploadToken: string, beforeAttempt?: () => void): Promise<Date | null> {
  let resp: Response;
  for (let attempt = 0; ; attempt++) {
    beforeAttempt?.();
    resp = await fetch(apiURL(`/api/v1/pastes/${id}/finalize`), {
      ...base, signal: AbortSignal.timeout(REQUEST_MS),
      method: 'POST',
      headers: { 'Nullbin-Upload-Token': uploadToken },
    });
    const retryable = resp.status === 409 || resp.status === 429 || resp.status === 503;
    if (!retryable || attempt >= 4) break;
    const after = Number(resp.headers.get('Retry-After'));
    await resp.body?.cancel();
    await sleep(Number.isFinite(after) && after > 0 ? Math.min(after, 30) * 1000 : 1000 * 2 ** attempt);
  }
  if (resp.status !== 200) throw await errorFrom(resp);
  const v = (await boundedJSON(resp, JSON_BYTES)) as Record<string, unknown>;
  const d = typeof v['expires_at'] === 'string' ? new Date(v['expires_at']) : null;
  return d && !Number.isNaN(d.getTime()) ? d : null;
}

/** The longest a paste can last (a month), with room for clock differences. */
const MAX_EXPIRES_IN = 31 * 24 * 3600;

/**
 * Starts downloading a paste's ciphertext. With a token it opens a burn paste
 * or a recipient link; `limited` says whether that link has an open limit
 * (one without sends no count). expiresIn is the seconds left, if known.
 */
export async function fetchPaste(id: string, burnToken: string | null = null, limited = true, recipientLink = false): Promise<{ body: ReadableStream<Uint8Array>; size: number; readsRemaining: number | null; expiresIn: number | null }> {
  // Only the wait for the response to start is limited here; a download can
  // take long, and ByteReader fails one that stops arriving.
  const started = new AbortController();
  const timer = setTimeout(() => started.abort(), REQUEST_MS);
  let resp: Response;
  try {
    resp = await fetch(apiURL(`/api/v1/pastes/${id}${burnToken === null ? '' : '/read'}`), {
      ...base, signal: started.signal, method: burnToken === null ? 'GET' : 'POST',
      headers: burnToken === null ? {} : { 'Nullbin-Burn-Token': burnToken },
    });
  } finally {
    clearTimeout(timer);
  }
  if (resp.status !== 200 || !resp.body) throw await errorFrom(resp);
  const size = Number(resp.headers.get('Content-Length'));
  let readsRemaining: number | null = null;
  if (burnToken !== null && (limited || recipientLink)) {
    const raw = resp.headers.get('Nullbin-Reads-Remaining');
    // Older servers support only single-open burns and omit this header. For
    // a separate link the server's answer decides, whatever the link says:
    // a count if the link has a limit, none if it has not.
    readsRemaining = raw === null ? (recipientLink ? null : 0) : Number(raw);
    if (readsRemaining !== null && ((raw !== null && !/^\d+$/.test(raw)) || !Number.isSafeInteger(readsRemaining) || readsRemaining < 0 || readsRemaining >= MAX_BURN_READS)) {
      await resp.body.cancel();
      throw new Error('The server sent an invalid read count.');
    }
  }
  const left = resp.headers.get('Nullbin-Expires-In');
  const expiresIn = left !== null && /^\d{1,8}$/.test(left) && Number(left) <= MAX_EXPIRES_IN ? Number(left) : null;
  return { body: resp.body, size: Number.isSafeInteger(size) && size > 0 ? size : 0, readsRemaining, expiresIn };
}

/** One recipient link as its owner sees it. */
export interface RecipientState {
  opens: number;
  /** null: no limit. */
  maxOpens: number | null;
  revoked: boolean;
}

/** The state of each separate link, for the holder of the delete token. */
export async function fetchRecipients(id: string, deleteToken: string): Promise<RecipientState[]> {
  const resp = await fetch(apiURL(`/api/v1/pastes/${id}/recipients`), {
    ...base, signal: AbortSignal.timeout(REQUEST_MS),
    method: 'GET',
    headers: { 'Nullbin-Delete-Token': deleteToken },
  });
  if (resp.status !== 200) throw await errorFrom(resp);
  const v = (await boundedJSON(resp, JSON_BYTES)) as Record<string, unknown>;
  const list = v['recipients'];
  if (!Array.isArray(list) || list.length < 2 || list.length > 20) throw new Error('The server sent an invalid response.');
  const count = (n: unknown) => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0;
  return list.map((item: unknown) => {
    const r = (typeof item === 'object' && item !== null ? item : {}) as Record<string, unknown>;
    const { opens, max_opens: max, revoked } = r;
    if (!count(opens) || !(max === null || (count(max) && (max as number) >= 1 && (max as number) <= MAX_BURN_READS)) || typeof revoked !== 'boolean') {
      throw new Error('The server sent an invalid response.');
    }
    return { opens: opens as number, maxOpens: max as number | null, revoked };
  });
}

/** Closes separate link n (counting from 0) for good. */
export async function revokeRecipient(id: string, deleteToken: string, n: number): Promise<void> {
  const resp = await fetch(apiURL(`/api/v1/pastes/${id}/recipients/${n}/revoke`), {
    ...base, signal: AbortSignal.timeout(REQUEST_MS),
    method: 'POST',
    headers: { 'Nullbin-Delete-Token': deleteToken },
  });
  if (resp.status !== 204) throw await errorFrom(resp);
}

/** Only the public format prefix is exposed before authorizing a burn. */
export async function fetchBurnPrefix(id: string): Promise<Uint8Array> {
  const resp = await fetch(apiURL(`/api/v1/pastes/${id}/prefix`), { ...base, signal: AbortSignal.timeout(REQUEST_MS), method: 'GET' });
  if (resp.status !== 200 || !resp.body) throw await errorFrom(resp);
  const reader = resp.body.getReader();
  const prefix = new Uint8Array(22);
  let off = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (off + value.length > prefix.length) throw new Error('Invalid paste prefix.');
      prefix.set(value, off);
      off += value.length;
    }
    if (off !== prefix.length) throw new Error('Invalid paste prefix.');
    return prefix;
  } finally {
    await reader.cancel().catch(() => {});
  }
}

export async function deletePaste(id: string, deleteToken: string): Promise<void> {
  const resp = await fetch(apiURL(`/api/v1/pastes/${id}`), {
    ...base, signal: AbortSignal.timeout(REQUEST_MS),
    method: 'DELETE',
    headers: { 'Nullbin-Delete-Token': deleteToken },
  });
  if (resp.status !== 204) throw await errorFrom(resp);
}

/** Regroups a stream of byte arrays into pieces of exactly `size` bytes (the last may be shorter). */
export async function* rechunk(src: AsyncIterable<Uint8Array>, size: number): AsyncGenerator<Uint8Array<ArrayBuffer>, void, undefined> {
  let buf = new Uint8Array(size);
  let len = 0;
  for await (const piece of src) {
    let off = 0;
    while (off < piece.length) {
      const take = Math.min(size - len, piece.length - off);
      buf.set(piece.subarray(off, off + take), len);
      len += take;
      off += take;
      if (len === size) {
        yield buf;
        buf = new Uint8Array(size);
        len = 0;
      }
    }
  }
  if (len > 0) yield buf.slice(0, len);
}

/** Posts one encrypted comment. Retries briefly while the paste is busy. */
export async function postComment(id: string, commentToken: string, data: Uint8Array<ArrayBuffer>): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    const resp = await fetch(apiURL(`/api/v1/pastes/${id}/comments`), {
      ...base, signal: AbortSignal.timeout(REQUEST_MS),
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream', 'Nullbin-Comment-Token': commentToken },
      body: data,
    });
    if (resp.status === 201) return;
    const err = await errorFrom(resp);
    const busy = resp.status === 409 && err.message.includes('busy');
    if (!busy || attempt >= 4) throw err;
    await sleep(250 * (attempt + 1));
  }
}

/** Fetches a discussion's encrypted comments, in arrival order. */
export async function fetchComments(id: string, commentToken: string): Promise<Uint8Array[]> {
  const resp = await fetch(apiURL(`/api/v1/pastes/${id}/comments`), {
    ...base, signal: AbortSignal.timeout(COMMENTS_MS),
    method: 'GET',
    headers: { 'Nullbin-Comment-Token': commentToken },
  });
  if (resp.status !== 200) throw await errorFrom(resp);
  const v = (await boundedJSON(resp, COMMENTS_JSON_BYTES, COMMENTS_MS)) as Record<string, unknown>;
  const list = v['comments'];
  if (!Array.isArray(list) || list.length > 200) throw new Error('The server sent an invalid response.');
  const out: Uint8Array[] = [];
  for (const item of list) {
    if (typeof item !== 'string' || item.length > 64 * 1024) continue;
    try {
      const bytes = Uint8Array.from(atob(item), (c) => c.charCodeAt(0));
      if (bytes.byteLength <= 32 * 1024) out.push(bytes);
    } catch {
      // Not base64: skip it. It could never decrypt anyway.
    }
  }
  return out;
}

// --- Null Chats ---
// Room response budgets mirror internal/rooms. The separately hosted API
// is not trusted to enforce its own response limits.
const ROOM_RECORDS = 1000;
const ROOM_RECORD_BYTES = 32 * 1024;
const ROOM_READ_BYTES = 64 * 1024;
const ROOM_JSON_BYTES = JSON_BYTES;

/** Bound decoded bytes before JSON parsing, even without Content-Length. */
async function boundedJSON(resp: Response, limit: number, timeout = REQUEST_MS): Promise<unknown> {
  if (Number(resp.headers.get('Content-Length')) > limit) {
    await resp.body?.cancel().catch(() => {});
    throw new Error('The server sent an oversized response.');
  }
  if (!resp.body) throw new Error('The server sent an invalid response.');
  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    void reader.cancel().catch(() => {});
  }, timeout);
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (timedOut) throw new Error('The server response timed out.');
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        await reader.cancel().catch(() => {});
        throw new Error('The server sent an oversized response.');
      }
      chunks.push(value);
    }
  } finally {
    clearTimeout(timer);
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown;
}

async function roomJSON(resp: Response): Promise<Record<string, unknown>> {
  const v = await boundedJSON(resp, ROOM_JSON_BYTES);
  if (typeof v !== 'object' || v === null || Array.isArray(v)) throw new Error('The server sent an invalid response.');
  return v as Record<string, unknown>;
}


export interface RoomCreated {
  id: string;
  ownerToken: string;
  memberToken: string;
}

/** Starts a room that lasts expiresIn seconds: one of 300, 1800, 3600, 10800, 43200, 86400, 259200 or 604800. */
export async function createRoom(expiresIn: number, maxMembers: number, inviteTtl: number): Promise<RoomCreated> {
  const resp = await fetch(apiURL('/api/v1/rooms'), {
    ...base, signal: AbortSignal.timeout(REQUEST_MS),
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ expires_in: expiresIn, max_members: maxMembers, invite_ttl: inviteTtl }),
  });
  if (resp.status !== 201) throw await errorFrom(resp, ROOM_JSON_BYTES);
  const v = await roomJSON(resp);
  const { id, owner_token: owner, member_token: member, slot } = v;
  if (typeof id !== 'string' || !ID.test(id) || typeof owner !== 'string' || !TOKEN.test(owner) || typeof member !== 'string' || !TOKEN.test(member) || slot !== 0) {
    throw new Error('The server sent an invalid response.');
  }
  return { id, ownerToken: owner, memberToken: member };
}

const ROOM_SLOTS = 20;
const validSlot = (n: unknown, min: number): n is number => typeof n === 'number' && Number.isInteger(n) && n >= min && n < ROOM_SLOTS;

/** Makes a single-use invite (owner only). */
export async function createInvite(id: string, ownerToken: string, ttl: number): Promise<{ token: string; slot: number }> {
  const resp = await fetch(apiURL(`/api/v1/rooms/${id}/invites?ttl=${ttl}`), {
    ...base, signal: AbortSignal.timeout(REQUEST_MS),
    method: 'POST',
    headers: { 'Nullbin-Owner-Token': ownerToken },
  });
  if (resp.status !== 201) throw await errorFrom(resp, ROOM_JSON_BYTES);
  const v = await roomJSON(resp);
  const { invite_token: token, slot } = v;
  if (typeof token !== 'string' || !TOKEN.test(token) || !validSlot(slot, 1)) throw new Error('The server sent an invalid response.');
  return { token, slot };
}

/** Uses an invite. It works once. */
export async function joinRoom(id: string, inviteToken: string): Promise<{ memberToken: string; slot: number }> {
  const resp = await fetch(apiURL(`/api/v1/rooms/${id}/join`), {
    ...base, signal: AbortSignal.timeout(REQUEST_MS),
    method: 'POST',
    headers: { 'Nullbin-Invite-Token': inviteToken },
  });
  if (resp.status !== 200) throw await errorFrom(resp, ROOM_JSON_BYTES);
  const v = await roomJSON(resp);
  const { member_token: token, slot } = v;
  if (typeof token !== 'string' || !TOKEN.test(token) || !validSlot(slot, 1)) throw new Error('The server sent an invalid response.');
  return { memberToken: token, slot };
}

/** Posts one encrypted record. */
export async function postRecord(id: string, memberToken: string, data: Uint8Array<ArrayBuffer>): Promise<void> {
  const resp = await fetch(apiURL(`/api/v1/rooms/${id}/records`), {
    ...base, signal: AbortSignal.timeout(REQUEST_MS),
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream', 'Nullbin-Member-Token': memberToken },
    body: data,
  });
  if (resp.status !== 201) throw await errorFrom(resp, ROOM_JSON_BYTES);
  await resp.body?.cancel();
}

export interface RoomRecords {
  records: { from: number; data: Uint8Array }[];
  next: number;
  expiresIn: number;
  /**
   * The batch holds every record the server had: it is under the record
   * limit, and so far under the byte limit that no further record could
   * have been left out. Reading again at once would return nothing. (A
   * server can always withhold records; this lets it do nothing new.)
   */
  complete: boolean;
}

/** Records one read returns at most (internal/rooms MaxReadBatch). */
const ROOM_READ_BATCH = 200;

/** Maximum long-poll wait in seconds (must match server maxRoomWaitSeconds). */
export const MAX_ROOM_WAIT = 20;

/** Combines a timeout with an optional caller AbortSignal (works on Safari 16.4+). */
function timedSignal(ms: number, external?: AbortSignal): { signal: AbortSignal; done: () => void } {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), ms);
  const onAbort = () => ac.abort();
  if (external) {
    if (external.aborted) ac.abort();
    else external.addEventListener('abort', onAbort, { once: true });
  }
  return {
    signal: ac.signal,
    done: () => {
      clearTimeout(timer);
      external?.removeEventListener('abort', onAbort);
    },
  };
}

/** Fetches the records after the first `after`, in server order. With wait > 0, long-polls up to `wait` seconds. */
export async function fetchRecords(id: string, memberToken: string, after: number, wait = 0, signal?: AbortSignal): Promise<RoomRecords> {
  if (!Number.isSafeInteger(after) || after < 0 || after > ROOM_RECORDS) throw new Error('Invalid room record index.');
  if (!Number.isSafeInteger(wait) || wait < 0 || wait > MAX_ROOM_WAIT) throw new Error('Invalid room wait duration.');
  const qs = wait > 0 ? `?after=${after}&wait=${wait}` : `?after=${after}`;
  const req = timedSignal(REQUEST_MS + wait * 1000, signal);
  let resp: Response;
  try {
    resp = await fetch(apiURL(`/api/v1/rooms/${id}/records${qs}`), {
      ...base, signal: req.signal,
      method: 'GET',
      headers: { 'Nullbin-Member-Token': memberToken },
    });
  } finally {
    req.done();
  }
  if (resp.status !== 200) throw await errorFrom(resp, ROOM_JSON_BYTES);
  const v = await roomJSON(resp);
  const { records, next, expires_in: left } = v;
  if (!Array.isArray(records) || records.length > ROOM_READ_BATCH || typeof next !== 'number' || !Number.isSafeInteger(next) || next > ROOM_RECORDS || next !== after + records.length ||
    typeof left !== 'number' || !Number.isSafeInteger(left) || left < 0 || left > 8 * 24 * 3600) {
    throw new Error('The server sent an invalid response.');
  }
  const out: { from: number; data: Uint8Array }[] = [];
  let totalBytes = 0;
  for (const item of records as unknown[]) {
    const r = (typeof item === 'object' && item !== null ? item : {}) as Record<string, unknown>;
    const from = r['from'];
    const data = r['data'];
    if (!validSlot(from, 0) || typeof data !== 'string' || data.length > Math.ceil(ROOM_RECORD_BYTES / 3) * 4) throw new Error('The server sent an invalid response.');
    let bytes: Uint8Array;
    try {
      bytes = Uint8Array.from(atob(data), (c) => c.charCodeAt(0));
    } catch {
      throw new Error('The server sent an invalid response.');
    }
    totalBytes += bytes.byteLength;
    if (bytes.byteLength < 41 || bytes.byteLength > ROOM_RECORD_BYTES || totalBytes > ROOM_READ_BYTES) throw new Error('The server sent an invalid response.');
    out.push({ from, data: bytes });
  }
  // The server adds records while they fit in ROOM_READ_BYTES, so a batch
  // with room for one more of the largest is not cut short.
  const complete = out.length < ROOM_READ_BATCH && totalBytes + ROOM_RECORD_BYTES <= ROOM_READ_BYTES;
  return { records: out, next, expiresIn: left, complete };
}

export type SlotState = 'invited' | 'pending' | 'joined' | 'removed' | 'expired';

/** Every used slot's state, for the owner. */
export async function fetchMembers(id: string, ownerToken: string): Promise<Map<number, SlotState>> {
  const resp = await fetch(apiURL(`/api/v1/rooms/${id}/members`), {
    ...base, signal: AbortSignal.timeout(REQUEST_MS),
    method: 'GET',
    headers: { 'Nullbin-Owner-Token': ownerToken },
  });
  if (resp.status !== 200) throw await errorFrom(resp, ROOM_JSON_BYTES);
  const v = await roomJSON(resp);
  const members = v['members'];
  if (typeof members !== 'object' || members === null || Array.isArray(members)) throw new Error('The server sent an invalid response.');
  const out = new Map<number, SlotState>();
  for (const [k, state] of Object.entries(members)) {
    const n = Number(k);
    if (!/^\d{1,2}$/.test(k) || !validSlot(n, 0) || (state !== 'invited' && state !== 'pending' && state !== 'joined' && state !== 'removed' && state !== 'expired')) throw new Error('The server sent an invalid response.');
    out.set(n, state);
  }
  return out;
}

/** Grants server permissions after the creator verifies the join proof. */
export async function admitMember(id: string, ownerToken: string, slot: number): Promise<void> {
  const resp = await fetch(apiURL(`/api/v1/rooms/${id}/members/${slot}/admit`), {
    ...base, signal: AbortSignal.timeout(REQUEST_MS),
    method: 'POST',
    headers: { 'Nullbin-Owner-Token': ownerToken },
  });
  if (resp.status !== 204) throw await errorFrom(resp, ROOM_JSON_BYTES);
}

/** Closes a member's slot for good (owner only). */
export async function removeMember(id: string, ownerToken: string, slot: number): Promise<void> {
  const resp = await fetch(apiURL(`/api/v1/rooms/${id}/members/${slot}/remove`), {
    ...base, signal: AbortSignal.timeout(REQUEST_MS),
    method: 'POST',
    headers: { 'Nullbin-Owner-Token': ownerToken },
  });
  if (resp.status !== 204) throw await errorFrom(resp, ROOM_JSON_BYTES);
}

/** Self-destructs the room for everyone. Any member can. */
export async function destroyRoom(id: string, memberToken: string): Promise<void> {
  const resp = await fetch(apiURL(`/api/v1/rooms/${id}`), {
    ...base, signal: AbortSignal.timeout(REQUEST_MS),
    method: 'DELETE',
    headers: { 'Nullbin-Member-Token': memberToken },
  });
  if (resp.status !== 204) throw await errorFrom(resp, ROOM_JSON_BYTES);
}

/** Bound for the message-of-the-day reply: 500 characters, JSON-escaped. */
const MOTD_JSON_BYTES = 8 * 1024;
const MOTD_MS = 10_000;

/** The server's message-of-the-day reply, read within a small bound. */
export async function fetchMOTD(): Promise<unknown> {
  const resp = await fetch(apiURL('/api/v1/motd'), { ...base, signal: AbortSignal.timeout(MOTD_MS), method: 'GET' });
  if (!resp.ok || resp.headers.get('Content-Type') !== 'application/json') {
    await resp.body?.cancel().catch(() => {});
    throw new Error('no message of the day');
  }
  return boundedJSON(resp, MOTD_JSON_BYTES, MOTD_MS);
}
