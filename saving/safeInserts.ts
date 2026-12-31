/**
 * New entries and replies (and edits, while their save waits for the key) are on screen at once and written to the database a moment later. Until that write has
 * really happened they are kept here, on the phone, in the app's encrypted storage:
 *  - the write fails (database busy, closed, being reopened): tried again until it works, never dropped;
 *  - the app is closed or killed in between: written at the next start (`replay`);
 *  - written, but the note about it is lost: seen by its id, never written twice.
 * Nothing in here knows the app: src/saving/entrySafety.ts connects it. Tested in __tests__/safeInserts.test.ts.
 */
export type Waiting<T = any> = { kind: string; id: string; owner: string; at: number; row: T };
export type Inserter<T = any> = { exists(id: string): Promise<boolean>; insert(row: T): Promise<void> };
export type SafeInsertsDeps = {
  read(): string | undefined;
  write(value: string | null): void;
  /** The account that is signed in now, or GUEST. */
  owner(): string;
  timeoutMs?: number;
  waits?: number[];
};

export const GUEST = 'guest';
const WAITS_MS = [1_000, 3_000, 10_000, 30_000];
const TIMEOUT_MS = 15_000;

export class SafeInserts {
  private rows = new Map<string, Waiting>();
  private inserters = new Map<string, Inserter>();
  private running = new Map<string, Promise<void>>();
  private timers = new Map<string, ReturnType<typeof setTimeout>>();
  private tries = new Map<string, number>();
  private written = new Map<string, (() => void)[]>();
  /** Changes when everything is cleared (sign-out): what is still running then writes nothing more. */
  private generation = 0;

  constructor(private deps: SafeInsertsDeps) {}

  register(kind: string, inserter: Inserter): void { this.inserters.set(kind, inserter); }

  has(id: string): boolean { return this.rows.has(id); }
  count(): number { return this.rows.size; }

  /** true = it is on the phone's disk now. false = only in memory: the caller must not forget its own copy yet. */
  keep(kind: string, id: string, row: any): boolean {
    this.load();
    this.rows.set(id, { kind, id, owner: this.deps.owner(), at: Date.now(), row });
    return this.save();
  }

  /** Called once, when the row is really in the database. */
  onWritten(id: string, cb: () => void): void {
    this.written.set(id, [...(this.written.get(id) ?? []), cb]);
  }

  /** It is about to be deleted: what was to follow the write (its uploads) isn't started any more. */
  dropCallbacks(id: string): void { this.written.delete(id); }

  /** Writes it now, if it is still waiting. Throws when that isn't possible; it keeps waiting then. */
  write(id: string): Promise<void> {
    const w = this.rows.get(id);
    if (!w) return Promise.resolve();
    const active = this.running.get(id);
    if (active) return active;
    const run: Promise<void> = this.once(w).finally(() => { if (this.running.get(id) === run) this.running.delete(id); });
    this.running.set(id, run);
    return run;
  }

  /** Writes it after `delayMs`, and again and again until it works. */
  schedule(id: string, delayMs: number): void {
    const old = this.timers.get(id);
    if (old) clearTimeout(old);
    this.timers.set(id, setTimeout(() => {
      this.timers.delete(id);
      if (!this.rows.has(id)) return;
      this.write(id).catch((e) => {
        if (!this.rows.has(id)) return;
        const n = this.tries.get(id) ?? 0;
        this.tries.set(id, n + 1);
        const waits = this.deps.waits ?? WAITS_MS;
        console.warn(`[Saving] ${this.rows.get(id)?.kind} not written yet (${String((e as any)?.message ?? e).slice(0, 80)}), trying again`);
        this.schedule(id, waits[Math.min(n, waits.length - 1)]);
      });
    }, delayMs));
  }

  /** The person removed it before it was ever written. */
  forget(id: string): void {
    this.written.delete(id);
    this.drop(id);
  }

  /** The caller wrote it itself: gone from here, unless something newer is waiting under the same id. */
  settled(id: string, row: any): void { if (this.rows.get(id)?.row === row) this.forget(id); }

  /** Something changed (keys are back, the app is leaving): try what is waiting at once. */
  kick(): void {
    for (const id of [...this.timers.keys()]) { this.tries.delete(id); this.schedule(id, 0); }
  }

  /** At the start: what the last run couldn't write. Resolves after the first try of each. */
  async replay(): Promise<void> {
    this.load();
    await Promise.all([...this.rows.keys()].map(async (id) => {
      try { await this.write(id); } catch { if (this.rows.has(id) && !this.timers.has(id)) this.schedule(id, (this.deps.waits ?? WAITS_MS)[0]); }
    }));
  }

  /** One try for everything. Returns how many are still waiting. */
  async flush(): Promise<number> {
    this.load();
    await Promise.all([...this.rows.keys()].map((id) => this.write(id).catch(() => {})));
    return this.rows.size;
  }

  /** Sign-out. */
  clear(): void {
    this.generation++;
    this.timers.forEach((t) => clearTimeout(t));
    this.timers.clear(); this.tries.clear(); this.written.clear(); this.running.clear(); this.rows.clear();
    try { this.deps.write(null); } catch {}
  }

  private async once(w: Waiting): Promise<void> {
    const now = this.deps.owner();
    if (w.owner !== now && w.owner !== GUEST) {
      // Another account is signed in: never into its diary. No account (or not known at this moment): it waits.
      if (now !== GUEST) { this.forget(w.id); return; }
      throw new Error('OTHER_ACCOUNT');
    }
    const inserter = this.inserters.get(w.kind);
    if (!inserter) throw new Error('NOT_READY');
    const mine = this.generation;
    // Signed out, removed, or a newer version was kept meanwhile (an edit): this one is not written any more.
    const stopped = () => mine !== this.generation || this.rows.get(w.id) !== w;
    const work = (async () => {
      if (await inserter.exists(w.id)) return;
      if (stopped()) return;
      try {
        await inserter.insert(w.row);
      } catch (e) {
        // Refused because an earlier, slow try got there after all?
        if (stopped() || !(await inserter.exists(w.id))) throw e;
      }
    })();
    work.catch(() => {}); // a late failure after the time limit
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      await Promise.race([work, new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('DATABASE_BUSY')), this.deps.timeoutMs ?? TIMEOUT_MS);
      })]);
    } finally { clearTimeout(timer); }
    if (stopped()) return;
    const done = this.written.get(w.id) ?? [];
    this.written.delete(w.id);
    this.drop(w.id);
    done.forEach((cb) => { try { cb(); } catch (e) { console.warn('[Saving]', e); } });
  }

  private drop(id: string): void {
    const t = this.timers.get(id);
    if (t) clearTimeout(t);
    this.timers.delete(id); this.tries.delete(id);
    if (this.rows.delete(id)) this.save();
  }

  /** What is stored and not known here yet (the storage opens after the app has started). */
  private load(): void {
    try {
      const all = JSON.parse(this.deps.read() || '[]');
      if (Array.isArray(all)) for (const w of all) if (w?.id && w.kind && !this.rows.has(w.id)) this.rows.set(w.id, w);
    } catch (e) { console.warn('[Saving] list not readable', e); }
  }

  private save(): boolean {
    try {
      const value = this.rows.size ? JSON.stringify([...this.rows.values()]) : null;
      this.deps.write(value);
      return (this.deps.read() ?? null) === value;
    } catch (e) {
      console.warn('[Saving] could not be kept on the phone', e);
      return false;
    }
  }
}

/** A write that may be repeated (an UPDATE): a busy database gets a second and a third chance. */
export async function tryAgain<T>(run: () => Promise<T>, waits: number[] = [300, 1_500]): Promise<T> {
  for (let n = 0; ; n++) {
    try { return await run(); } catch (e) {
      if (n >= waits.length) throw e;
      await new Promise((r) => setTimeout(r, waits[n]));
    }
  }
}
