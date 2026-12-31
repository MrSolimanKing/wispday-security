/**
 * Readable copies that must not stay on the phone: exports the person made, a decrypted photo or recording that was
 * needed for a moment (sharing, reading handwriting, a transcript). Whoever makes one deletes it; this takes care of
 * what is left when the app was closed in between, and of what earlier versions never deleted.
 *
 * Only files the app can make again, only from before this start, and never one that an unsent upload or the draft
 * still points to. The diary itself (databases, encrypted media, drafts folder, backups waiting to be saved) is not
 * touched. Tested with real files in __tests__/readableLeftovers.test.ts.
 */
import fs, { Paths } from 'react-native-nitro-file-system';

/** Quick exports and the recovery-code file are made here: never backed up by iOS, unlike Documents. */
export const READABLE_EXPORT_DIR = 'quick-export';

const startedAt = Date.now();

const DOCUMENT_FILE = /^(diary_export_\d{4}-\d{2}-\d{2}[^/]*\.(json|pdf)|diary_recovery_key\.txt)$/;
const CACHE_FILE = /^(dec_|eph_|tmp-drawing-)/;
const CACHE_DIRS = [READABLE_EXPORT_DIR, 'secure-export', 'card-share', 'entry-share', 'book-export', 'wispday-backup-tmp'];
const TMP_FILE = /^(wd-markup-|mac-photo-)/;
const TMP_DIRS = ['wd-photo', 'secure-scan', 'card-posters', 'card-images', 'card-share'];

const strip = (p: string) => p.replace(/^file:\/\//, '').replace(/\/+$/, '');

/** `inUse`: text that holds every path still needed (upload queue, draft). Null = unknown: temporary files stay. */
export async function removeReadableLeftovers(opts: { inUse: string | null; before?: number }): Promise<number> {
  const before = opts.before ?? startedAt;
  const documents = strip(String(Paths.document));
  const cache = strip(String(Paths.cache));
  let removed = 0;

  const file = async (path: string, check: boolean) => {
    try {
      const info: any = await fs.promises.stat(path);
      if (typeof info.isDirectory === 'function' && info.isDirectory()) return;
      const ms = (v: any, d: any) => Number(v ?? (d ? new Date(d).getTime() : NaN));
      // The latest of both: a copied file keeps the old "changed" time of its source.
      const changed = Math.max(ms(info.mtimeMs, info.mtime), ms(info.ctimeMs, info.ctime ?? info.mtime));
      if (!(changed < before)) return; // from this start, or the time isn't known
      if (check && (opts.inUse === null || opts.inUse.includes(path.slice(path.lastIndexOf('/') + 1)))) return;
      await fs.promises.unlink(path);
      removed++;
    } catch { /* gone already */ }
  };
  const list = async (dir: string): Promise<string[]> => {
    try { return fs.existsSync(dir) ? (await fs.promises.readdir(dir)).map(String) : []; } catch { return []; }
  };
  const folder = async (dir: string, check: boolean) => { for (const name of await list(dir)) await file(`${dir}/${name}`, check); };

  for (const name of await list(documents)) if (DOCUMENT_FILE.test(name)) await file(`${documents}/${name}`, false);
  for (const name of await list(cache)) if (CACHE_FILE.test(name)) await file(`${cache}/${name}`, true);
  for (const dir of CACHE_DIRS) await folder(`${cache}/${dir}`, false);

  const at = cache.indexOf('/Library/Caches');
  if (at > 0) {
    const tmp = `${cache.slice(0, at)}/tmp`;
    for (const name of await list(tmp)) if (TMP_FILE.test(name)) await file(`${tmp}/${name}`, true);
    for (const dir of TMP_DIRS) await folder(`${tmp}/${dir}`, true);
  }
  return removed;
}

/** What is still pointed to, or null when it can't be read right now. */
function stillInUse(): string | null {
  try {
    const { uploadStorage } = require('../utils/UploadQueueManager');
    const { appStorage } = require('../storage/AppStorage');
    if (!appStorage.isReady) return null; // the draft can't be read yet
    return `${uploadStorage.getString('pending_uploads') ?? ''}\n${appStorage.getString('user_dream_draft') ?? ''}\n${appStorage.getString('unsaved_rows_v1') ?? ''}`;
  } catch { return null; }
}

let started = false;
/** Once per start: a moment after the launch (needs no key, so also behind the lock screen), and once Home is there. */
export function cleanReadableLeftoversAtStart(): void {
  if (started) return;
  started = true;
  const run = () => { removeReadableLeftovers({ inUse: stillInUse() }).then((n) => { if (n) console.log(`🧹 [Leftovers] ${n} removed`); }).catch(() => {}); };
  setTimeout(run, 3_000);
  try { require('../utils/appMilestones').onHomeReady(() => setTimeout(run, 6_000)); } catch {}
}

/** Sign-out: everything readable goes, also from this session. */
export const removeAllReadableLeftovers = () => removeReadableLeftovers({ inUse: '', before: Number.MAX_SAFE_INTEGER });

/** A finished export: gone a minute after the share sheet closed (some apps read the file a little later). */
export function removeExportSoon(path: string | null | undefined, delayMs = 60_000): void {
  if (!path) return;
  const clean = strip(path);
  if (!clean.includes(`/${READABLE_EXPORT_DIR}/`)) return; // only ever our own export folder
  const go = () => { fs.promises.unlink(clean).catch(() => {}); };
  if (delayMs <= 0) go(); else setTimeout(go, delayMs);
}
