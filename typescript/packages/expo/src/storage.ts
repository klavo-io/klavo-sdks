/**
 * Serialized, chunked expo-secure-store engine (<= 1800 UTF-8 bytes per chunk).
 *
 * Defeats expo-secure-store's hard 2048-byte per-key ceiling on iOS/Android when
 * storing Klavo at+jwt tokens carrying up to 2048 bytes of org_permissions.
 */

export const MAX_CHUNK_BYTES = 1800;

export interface ExpoSecureStoreLike {
  getItemAsync(key: string): Promise<string | null>;
  setItemAsync(key: string, value: string): Promise<void>;
  deleteItemAsync(key: string): Promise<void>;
}

export interface KlavoExpoSession {
  accessToken: string;
  refreshToken?: string;
  expiresAt: number; // epoch ms
  scope?: string;
  user?: {
    sub: string;
    email?: string;
    name?: string;
  };
  orgId?: string;
  orgSlug?: string;
  orgName?: string;
  orgRole?: string;
  orgRoles: string[];
  orgPermissions: string[];
  actor?: {
    sub: string;
    agentSlug?: string;
    clientId?: string;
  };
}

interface ChunkMeta {
  v: 1;
  chunks: number;
}

const encoder = new TextEncoder();

/** Split a string into chunks strictly <= maxBytes in UTF-8 without splitting multi-byte code points. */
export function splitUtf8Chunks(value: string, maxBytes = MAX_CHUNK_BYTES): string[] {
  if (!value) return [""];
  const chunks: string[] = [];
  let current = "";
  let currentBytes = 0;

  for (const ch of value) {
    const chBytes = encoder.encode(ch).byteLength;
    if (currentBytes + chBytes > maxBytes && current.length > 0) {
      chunks.push(current);
      current = ch;
      currentBytes = chBytes;
    } else {
      current += ch;
      currentBytes += chBytes;
    }
  }
  if (current.length > 0) {
    chunks.push(current);
  }
  return chunks;
}

/** In-memory SecureStore adapter for deterministic Node/Vitest tests. */
export class InMemoryExpoSecureStore implements ExpoSecureStoreLike {
  readonly data = new Map<string, string>();
  readonly maxBytes: number;

  constructor(maxBytes = 2048) {
    this.maxBytes = maxBytes;
  }

  async getItemAsync(key: string): Promise<string | null> {
    return this.data.get(key) ?? null;
  }

  async setItemAsync(key: string, value: string): Promise<void> {
    const bytes = encoder.encode(value).byteLength;
    if (bytes > this.maxBytes) {
      throw new Error(`Value for key '${key}' exceeds ${this.maxBytes} bytes (${bytes} bytes).`);
    }
    this.data.set(key, value);
  }

  async deleteItemAsync(key: string): Promise<void> {
    this.data.delete(key);
  }
}

export class ChunkedExpoSecureStore {
  private readonly store: ExpoSecureStoreLike;
  private readonly keyPrefix: string;
  private readonly maxChunkBytes: number;
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(store: ExpoSecureStoreLike, keyPrefix = "klavo_session", maxChunkBytes = MAX_CHUNK_BYTES) {
    if (maxChunkBytes <= 0 || maxChunkBytes > MAX_CHUNK_BYTES) {
      throw new Error(`maxChunkBytes must be between 1 and ${MAX_CHUNK_BYTES}.`);
    }
    this.store = store;
    this.keyPrefix = keyPrefix;
    this.maxChunkBytes = maxChunkBytes;
  }

  private metaKey(): string {
    return `${this.keyPrefix}.meta`;
  }

  private chunkKey(index: number): string {
    return `${this.keyPrefix}.chunk.${index}`;
  }

  private enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.writeQueue.then(fn, fn);
    this.writeQueue = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  private async readMeta(): Promise<ChunkMeta | null> {
    const raw = await this.store.getItemAsync(this.metaKey());
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as Partial<ChunkMeta>;
      if (parsed.v === 1 && typeof parsed.chunks === "number" && Number.isInteger(parsed.chunks) && parsed.chunks > 0) {
        return { v: 1, chunks: parsed.chunks };
      }
      return null;
    } catch {
      return null;
    }
  }

  private async clearUnlocked(): Promise<void> {
    const meta = await this.readMeta();
    await this.store.deleteItemAsync(this.metaKey());
    const count = meta?.chunks ?? 0;
    for (let i = 0; i < count; i++) {
      await this.store.deleteItemAsync(this.chunkKey(i));
    }
    // Defensive sweep for orphaned trailing chunk keys (including after corrupt .meta)
    for (let i = count; i < Math.max(count + 16, 64); i++) {
      const existing = await this.store.getItemAsync(this.chunkKey(i));
      if (existing === null) break;
      await this.store.deleteItemAsync(this.chunkKey(i));
    }
  }

  async save(session: KlavoExpoSession | null): Promise<void> {
    return this.enqueue(async () => {
      if (session === null) {
        await this.clearUnlocked();
        return;
      }

      // Explicitly omit any accidental raw idToken property before serializing
      const compact: KlavoExpoSession = {
        accessToken: session.accessToken,
        refreshToken: session.refreshToken,
        expiresAt: session.expiresAt,
        scope: session.scope,
        user: session.user,
        orgId: session.orgId,
        orgSlug: session.orgSlug,
        orgName: session.orgName,
        orgRole: session.orgRole,
        orgRoles: [...(session.orgRoles ?? [])],
        orgPermissions: [...(session.orgPermissions ?? [])],
        actor: session.actor,
      };
      const serialized = JSON.stringify(compact);
      const chunks = splitUtf8Chunks(serialized, this.maxChunkBytes);
      const previousMeta = await this.readMeta();

      // Write all new chunks FIRST, then commit .meta LAST
      for (let i = 0; i < chunks.length; i++) {
        await this.store.setItemAsync(this.chunkKey(i), chunks[i]);
      }
      const nextMeta: ChunkMeta = { v: 1, chunks: chunks.length };
      await this.store.setItemAsync(this.metaKey(), JSON.stringify(nextMeta));

      // Deterministically remove stale trailing chunks from a larger prior session
      const prevCount = previousMeta?.chunks ?? 0;
      for (let i = chunks.length; i < prevCount; i++) {
        await this.store.deleteItemAsync(this.chunkKey(i));
      }
    });
  }

  async load(): Promise<KlavoExpoSession | null> {
    return this.enqueue(async () => {
      const rawMeta = await this.store.getItemAsync(this.metaKey());
      if (rawMeta === null) return null;
      const meta = await this.readMeta();
      if (!meta) {
        await this.clearUnlocked();
        return null;
      }

      const parts: string[] = [];
      for (let i = 0; i < meta.chunks; i++) {
        const part = await this.store.getItemAsync(this.chunkKey(i));
        if (part === null) {
          await this.clearUnlocked();
          return null;
        }
        parts.push(part);
      }

      try {
        const parsed = JSON.parse(parts.join("")) as KlavoExpoSession;
        if (!parsed || typeof parsed !== "object" || typeof parsed.accessToken !== "string") {
          await this.clearUnlocked();
          return null;
        }
        return parsed;
      } catch {
        await this.clearUnlocked();
        return null;
      }
    });
  }

  async clear(): Promise<void> {
    return this.enqueue(async () => {
      await this.clearUnlocked();
    });
  }
}
