/**
 * Standard security: gets the keys back into memory after they were wiped in the background, and keeps trying
 * until it works.
 *
 * The case (owner's Mac, 28 Dec 2026): the Mac slept, the keys were wiped 20 s later as always. The app was
 * active again behind the login screen, where the Keychain refuses ("User interaction is not allowed"). It was
 * asked once, and nothing asked again: text stayed on screen, photos stayed empty until the app was restarted.
 *
 * Rules: never in Maximum Security / Vault (that is Face ID's job), only while the app is in front, one attempt
 * at a time, and only reading. Tested in __tests__/keyReturn.test.ts.
 */
export type KeyReturnDeps = {
  /** Keys that belong in memory are not there. */
  needed(): boolean;
  inFront(): Promise<boolean>;
  /** Reads the keys. Never throws. */
  unlock(): Promise<unknown>;
  /** The keys are back: databases, sync. */
  after(): Promise<void>;
  /** Changes with every wipe. */
  wipes(): number;
  wipe(): void;
};

const WAITS_MS = [1_000, 2_000, 3_000, 5_000];

export class KeyReturn {
  private running: Promise<boolean> | null = null;
  private wake: (() => void) | null = null;

  constructor(private deps: KeyReturnDeps) {}

  /** true = the keys are there. Called again while it runs: tries at once instead of waiting. */
  start(force = false): Promise<boolean> {
    if (this.running) { this.wake?.(); return this.running; }
    const run = this.loop(force).catch((e) => { console.warn('[KeyReturn]', e); return false; })
      .finally(() => { if (this.running === run) this.running = null; });
    this.running = run;
    return run;
  }

  private async loop(force: boolean): Promise<boolean> {
    const { deps } = this;
    for (let n = 0; ; n++) {
      if (!(force && n === 0) && !deps.needed()) return true;
      if (!(await deps.inFront())) return false; // coming back starts it again
      const wipes = deps.wipes();
      const unlocked = await deps.unlock();
      if (deps.wipes() !== wipes && !(await deps.inFront())) { deps.wipe(); return false; } // left meanwhile: the wipe counts
      if (!deps.needed()) {
        if (unlocked) await deps.after();
        return true;
      }
      if (n === 0) console.warn('[KeyReturn] the Keychain gave no key yet, trying again');
      await new Promise<void>((resolve) => {
        const timer = setTimeout(done, WAITS_MS[Math.min(n, WAITS_MS.length - 1)]);
        function done() { clearTimeout(timer); resolve(); }
        this.wake = done;
      });
      this.wake = null;
    }
  }
}
