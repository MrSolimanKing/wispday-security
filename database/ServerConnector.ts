
import { CrudEntry, UpdateType, PowerSyncBackendConnector, AbstractPowerSyncDatabase } from '@powersync/react-native';
import api from '../api/client'; 
import { logStartup, markWork } from '../utils/startupTimings';
import { rec, scrub, shortId, syncRecorderOn } from './sync/syncRecorder';
import { encryptionService } from '../middleware/EncryptionMiddleware';
import { sealOutgoing } from './outgoingSeal';

// Upload results in the Startup timings report (capped, so a retry loop can't flood it).
let syncLogged = 0;
const syncLog = (line: string) => { if (syncLogged++ < 40) logStartup(line); };

/** Sync recorder (not on the App Store): which entries and which fields are going up, never their values. */
const recOps = (ops: { table: string; op: string; id: string; data?: any }[]): string =>
  ops.slice(0, 5).map((o) => `${o.table} ${o.op} ${shortId(o.id)}${o.data ? ` (${Object.keys(o.data).filter((k) => k !== 'id' && !k.startsWith('_')).slice(0, 12).join(',')})` : ''}`).join(' | ')
  + (ops.length > 5 ? ` | +${ops.length - 5} more` : '');

/** Tables the server syncs (same mapping as syncSingleEntry's switch). */
const SYNCED_TABLES = new Set(['items', 'item_replies', 'habits', 'daily_habit_logs', 'goals', 'collections', 'collection_items']);
/** Changes per request. The server accepts up to 250. */
const BATCH_SIZE = 200;
/** Keep each request under typical proxy limits (nginx's default is 1 MB). */
const MAX_BATCH_BYTES = 900_000;

export class ServerConnector implements PowerSyncBackendConnector { 
  /** null = not tried yet, false = this server has no batch endpoint (older backend) → one by one. */
  private batchSupported: boolean | null = null;
  /** Halved after a 413 (request too large) from a proxy. */
  private maxBatchBytes = MAX_BATCH_BYTES;
   
  // ==========================================================
  // 1. TRANSFORMER: Maps Frontend (CamelCase) -> Backend (Snake_case)
  // ==========================================================
  transformOutgoingData(table: string, data: any) {
    if (!data) return data;
    const transformed = { ...data };
  
    // Fields where parse failure should THROW (keeps op in queue for retry)
    // rather than silently replacing user data with an empty array.
    const parseJsonField = (field: string) => {
      const value = transformed[field];
      if (!value || typeof value !== 'string') return; // null/undefined/already parsed — fine
  
      try {
        transformed[field] = JSON.parse(value);
      } catch (e) {
        // ── FIX: Do NOT replace with []. Leave the raw string. ──────────────
        // The server will either:
        //   (a) Accept the raw JSON string (Django REST Framework does this for
        //       JSONFields when the value is already a valid JSON string).
        //   (b) Reject with 400 → syncSingleEntry catches it, logs it, and
        //       drops it as unrecoverable — same outcome as before but now
        //       it's a deliberate decision, not silent data destruction.
        //
        // We keep the raw string so at minimum the server sees SOMETHING
        // rather than an empty array that overwrites real data.
        console.warn(
          `⚠️ [Connector] Failed to parse JSON field "${field}" for table "${table}". ` +
          `Sending raw string to server. (${String(value).length} characters)`
        );
        // transformed[field] stays as the raw string — no assignment needed
      }
    };
  
    const parseJsonFields = (fields: string[]) => fields.forEach(parseJsonField);
  
    if (table === 'items') {
      if ('selectedMood' in transformed) { transformed.selected_mood  = transformed.selectedMood;  delete transformed.selectedMood;  }
      if ('moodIntensity' in transformed) { transformed.mood_intensity = transformed.moodIntensity; delete transformed.moodIntensity; }
      if ('moodEnergy' in transformed)    { transformed.mood_energy    = transformed.moodEnergy;    delete transformed.moodEnergy;    }
      if ('attribute' in transformed)     { transformed.attributes     = transformed.attribute;     delete transformed.attribute;     }
      if ('itemSummery' in transformed)   { transformed.item_summary   = transformed.itemSummery;   delete transformed.itemSummery;   }
      if ('categories' in transformed)    { transformed.all_categories = transformed.categories;    delete transformed.categories;    }
      if ('fontFamily' in transformed)    { transformed.font_family    = transformed.fontFamily;    delete transformed.fontFamily;    }
      if ('fontColor' in transformed)     { transformed.font_color     = transformed.fontColor;     delete transformed.fontColor;     }
  
      if ('starred' in transformed)    transformed.starred    = Boolean(transformed.starred);
      if ('vectorized' in transformed) transformed.vectorized = Boolean(transformed.vectorized);
  
      parseJsonFields(['media_items', 'weather_data', 'attributes', 'all_categories']);
    }
  
    if (table === 'item_replies') {
      if ('item_id' in transformed) {
        transformed.entry = transformed.item_id;
        delete transformed.item_id;
      }
    }
  
    if (table === 'habits') {
      parseJsonFields(['frequency_days', 'reminder_times', 'quick_increments']);
    }
  
    if (table === 'daily_habit_logs') {
      if ('habit_id' in transformed) {
        transformed.habit = transformed.habit_id;
        delete transformed.habit_id;
      }
      parseJsonFields(['snapshot']);
    }
  
    if (table === 'collection_items') {
      if ('collection_id' in transformed) {
        transformed.collection = transformed.collection_id;
        delete transformed.collection_id;
      }
      if ('item_id' in transformed) {
        transformed.entry = transformed.item_id;
        delete transformed.item_id;
      }
    }
  
    if (table === 'goals') {
      if ('userId' in transformed) { transformed.user_id = transformed.userId; delete transformed.userId; }
  
      if (transformed.difficulty_rating  == null) transformed.difficulty_rating  = 0;
      if (transformed.estimated_duration == null) transformed.estimated_duration = 0;
      if (transformed.actual_duration    == null) transformed.actual_duration    = 0;
  
      parseJsonFields([
        'tags', 'milestones', 'obstacles', 'resources', 'manual_reminders',
        'sentiment_trend', 'blockers', 'linked_entry_ids', 'linked_habit_ids',
        'sub_goal_ids', 'depends_on_goal_ids', 'snapshot_history', 'lessons_learned'
      ]);
    }
  
    delete transformed._status;
    delete transformed._id;
  
    return transformed;
  }

  // ==========================================================
  // 2. UPLOAD LOGIC
  // ==========================================================
  private okBatches = 0;

  async uploadData(database: AbstractPowerSyncDatabase): Promise<void> {
    markWork('sync upload');
      // Many changes per request (an import of 50k entries = ~250 requests instead of 50,000).
      if (this.batchSupported !== false && (await this.uploadBatch(database))) return;

      const transaction = await database.getNextCrudTransaction();
      if (!transaction) return;
  
      try {
        if (transaction.crud.length > 0) {
            console.log(`⚡️ PowerSync: Processing ${transaction.crud.length} items...`);
        }

        for (const op of transaction.crud) {
          await this.syncSingleEntry(op);
        } 
        
        // ✅ ONLY COMPLETE THE TRANSACTION IF THE ENTIRE LOOP SUCCEEDS.
        await transaction.complete();
        console.log("✅ Transaction completed successfully.");
        
      } catch (error) {
        console.error('❌ Upload Transaction Failed (Will automatically retry):', error);
        syncLog(`Upload: one-by-one FAILED (${(error as any)?.response?.status ?? (error as any)?.message}) – ${transaction.crud[0]?.table} ${transaction.crud[0]?.op} ${transaction.crud[0]?.id}`);
        // 🚨 CRITICAL FIX: DO NOT catch and run transaction.complete() here!
        // Throwing/bypassing complete() tells PowerSync to preserve user data and retry later.
      }
    }  


  /**
   * What the server gets of one change: private fields encrypted with the account's key (outgoingSeal.ts). Throws when
   * that isn't possible: nothing is sent, the change stays in the queue and PowerSync tries again.
   */
  private outgoing(op: CrudEntry): any {
    let data = op.opData;
    try {
      data = sealOutgoing(op.table, op.opData, encryptionService.outgoingKeys, op.op === UpdateType.PATCH);
    } catch (e) {
      syncLog(`Upload: held back, ${op.table} can't be encrypted right now (${String((e as any)?.message ?? e).slice(0, 40)})`);
      throw e;
    }
    return this.transformOutgoingData(op.table, data);
  }

  /**
   * Uploads up to BATCH_SIZE pending changes in one request to /journal/sync/batch/, which applies
   * each one exactly like the single endpoints (same recovery rules: POST-400 → PATCH,
   * PATCH-404 → POST, bad payloads dropped). Returns false only when the server has no batch
   * endpoint – then the caller uploads one by one, as before.
   */
  private async uploadBatch(database: AbstractPowerSyncDatabase): Promise<boolean> {
    const build = (op: CrudEntry) => ({
      table: op.table,
      op: op.op,
      id: op.id,
      data: op.op === UpdateType.DELETE ? undefined : { ...this.outgoing(op), id: op.id },
    });
    const made = new Map<number, ReturnType<typeof build>>(); // each change is prepared once
    const toOp = (op: CrudEntry) => {
      const known = made.get(op.clientId);
      if (known) return known;
      const next = build(op);
      made.set(op.clientId, next);
      return next;
    };
    const keep = (op: CrudEntry) => !op.id.startsWith('kickstart-') && SYNCED_TABLES.has(op.table);

    let batch = await database.getCrudBatch(BATCH_SIZE);
    if (!batch) return true; // nothing to upload

    // Size cap: if the first N changes are too big for one request, take fewer (always at least one).
    let size = 0;
    let fit = 0;
    for (const op of batch.crud) {
      size += keep(op) ? JSON.stringify(toOp(op)).length : 0;
      if (fit > 0 && size > this.maxBatchBytes) break;
      fit++;
    }
    if (fit < batch.crud.length) {
      batch = await database.getCrudBatch(fit); // the same first `fit` changes
      if (!batch) return true;
    }

    const ops = batch.crud.filter(keep).map(toOp);

    if (!ops.length) {
      await batch.complete(); // only ghost / unmapped rows: nothing for the server
      return true;
    }

    const recAt = Date.now();
    if (syncRecorderOn()) rec(`UPLOAD start: ${recOps(ops)}`);
    try {
      const res: any = await api.request({ url: '/journal/sync/batch/', method: 'POST', data: { ops } });
      this.batchSupported = true;
      const results: any[] = res?.data?.results ?? [];
      const dropped = results.filter(r => r?.status === 'dropped');
      rec(`UPLOAD ok: ${ops.length} in ${Date.now() - recAt} ms${dropped.length ? ` – ${dropped.length} DROPPED BY SERVER` : ''}`);
      if (dropped.length) {
        console.warn(`🛑 [Sync] ${dropped.length}/${ops.length} changes dropped by the server`, dropped.slice(0, 3));
        syncLog(`Upload: server dropped ${dropped.length} of ${ops.length} – ${JSON.stringify(dropped.slice(0, 2)).slice(0, 240)}`);
      }
      await batch.complete();
      console.log(`✅ [Sync] uploaded ${ops.length} changes in one request`);
      this.okBatches++;
      if (this.okBatches <= 3 || this.okBatches % 20 === 0) syncLog(`Upload: batch #${this.okBatches} ok – ${ops.length} changes (${ops.filter(o => o.table === 'items' && o.op === 'PUT').length} new entries)`);
      return true;
    } catch (error: any) {
      const status = error?.response?.status;
      rec(`UPLOAD FAILED after ${Date.now() - recAt} ms: ${status ?? scrub(error?.message)}`);
      if (status === 413 && this.maxBatchBytes > 50_000) {
        this.maxBatchBytes = Math.floor(this.maxBatchBytes / 2); // a proxy limit: smaller requests from now on
        console.warn(`[Sync] request too large – batches capped at ${this.maxBatchBytes} bytes`);
        return true;
      }
      if (this.batchSupported === null && (status === 404 || status === 405)) {
        console.warn('[Sync] server has no batch endpoint yet – uploading one by one');
        syncLog(`Upload: server has no batch endpoint (${status}) – one request per change`);
        this.batchSupported = false;
        return false;
      }
      // Auth / server / network error: keep the batch. PowerSync calls uploadData again later
      // (same as the one-by-one path, which also leaves its transaction in the queue).
      console.error(`❌ [Sync] batch upload failed (${status ?? error?.message}) – will retry`);
      const body = error?.response?.data;
      syncLog(`Upload: batch of ${ops.length} FAILED (${status ?? error?.message}) ${body ? JSON.stringify(body).slice(0, 240) : ''} – first: ${ops[0]?.table} ${ops[0]?.op} ${ops[0]?.id}`);
      return true;
    }
  }

  async syncSingleEntry(op: CrudEntry) {
  const { op: operation, table, id } = op;
  console.log(`📤 Processing ${operation} for ${table} (${id})`);
 
  if (id.startsWith('kickstart-')) {
      console.log(`🧹 [ServerConnector] Intercepted ghost kickstart (${id}). Dropping silently.`);
      return; 
    }

  const mappedData = this.outgoing(op);
 
  let endpoint = '';
  switch (table) {
    case 'items':            endpoint = 'entries';          break;
    case 'item_replies':     endpoint = 'replies';          break;
    case 'habits':           endpoint = 'habits';           break;
    case 'daily_habit_logs': endpoint = 'habit-logs';       break;
    case 'goals':            endpoint = 'goals';            break;
    case 'collections':      endpoint = 'collections';      break;
    case 'collection_items': endpoint = 'collection-items'; break;
    default:
      console.log(`⚠️ No endpoint mapped for table: ${table}. Skipping.`);
      return;
  }
 
  let method: string = 'POST';
  let url    = `/journal/${endpoint}/`;
  // Always keep id in the body — both POST and retry PATCH need it.
  let data: any = { ...mappedData, id };
 
  if (operation === UpdateType.PATCH) {
    method = 'PATCH';
    url    = `/journal/${endpoint}/${id}/`;
    data   = { ...mappedData, id }; // FIX B: id is now always present
  } else if (operation === UpdateType.DELETE) {
    method = 'DELETE';
    url    = `/journal/${endpoint}/${id}/`;
    data   = undefined;
  }
 
  try {
    await api.request({ url, method, data });
    console.log(`✅ UPLOAD SUCCESS: ${table} ${id}`);
 
  } catch (error: any) {
    const status = error.response?.status;
 
    // ── 1. AUTH ── pause the queue so the token interceptor can refresh ───
    if (status === 401 || status === 403) {
      console.warn(`🛑 Auth error ${status} for ${table} ${id}. Pausing queue.`);
      throw error;
    }
 
    // ── 2. PATCH-404 ── item doesn't exist on server yet, create it ───────
    // FIX A: This case was previously swallowed by the blanket 4xx guard.
    // A PATCH-404 means the server has never seen this item (created offline,
    // replication lag, etc.). The correct recovery is a POST to create it.
    if (method === 'PATCH' && status === 404) {
      console.warn(`⚠️ PATCH-404 for ${table} ${id} — item missing on server. Retrying as POST...`);
      try {
        await api.request({
          url:    `/journal/${endpoint}/`,
          method: 'POST',
          data:   { ...mappedData, id }, // FIX B: id always present
        });
        console.log(`✅ PATCH→POST RETRY SUCCESS: ${table} ${id}`);
        return;
      } catch (retryError: any) {
        const rs = retryError.response?.status;
        if (rs === 400 || rs === 409) {
          // 409 = already exists (race with another device's POST) — safe to drop.
          // 400 = genuinely bad payload — retrying won't help, drop to unblock.
          console.warn(`🛑 POST retry got ${rs} for ${table} ${id}. Dropping to unblock queue.`);
          return;
        }
        throw retryError; // 5xx / network → retry later
      }
    }
 
    // ── 3. POST-400/409 ── might already exist, retry as PATCH ───────────
    if (method === 'POST' && (status === 400 || status === 409)) {
      console.warn(`⚠️ POST-${status} for ${table} ${id} — might already exist. Retrying as PATCH...`);
      try {
        await api.request({
          url:    `/journal/${endpoint}/${id}/`,
          method: 'PATCH',
          data:   { ...mappedData, id }, // FIX B: id always present
        });
        console.log(`✅ POST→PATCH RETRY SUCCESS: ${table} ${id}`);
        return;
      } catch (retryError: any) {
        const rs = retryError.response?.status;
        if (rs >= 400 && rs < 500 && rs !== 401 && rs !== 403) {
          console.error(`🛑 Unrecoverable ${rs} on PATCH retry for ${table} ${id}. Dropping.`);
          return;
        }
        throw retryError;
      }
    }
 
    // ── 4. DELETE-404 ── already gone on server, consider it done ─────────
    if (method === 'DELETE' && status === 404) {
      console.warn(`⚠️ DELETE-404 for ${table} ${id} — already absent on server. Dropping cleanly.`);
      return;
    }
 
    // ── 5. Remaining 4xx ── bad payload, unrecoverable, drop to unblock ───
    if (status >= 400 && status < 500) {
      console.warn(`🛑 Unrecoverable ${status} for ${table} ${id}. Dropping to unblock queue.`);
      return;
    }
 
    // ── 6. 5xx / network ── throw so PowerSync retries later ──────────────
    console.error(`❌ NETWORK/SERVER ERROR [${table} ${id}]:`, error.message);
    throw error;
  }
}

  
  async fetchCredentials() {
    markWork('sync sign-in token');
    let response: any;
    try {
      response = await api.get('/accounts/api/powersync/token/');
    } catch (e: any) {
      syncLog(`Sync: sign-in token FAILED (${e?.response?.status ?? e?.message})`);
      throw e;
    }
    if (!response?.data?.powersync_url || !response?.data?.token) syncLog('Sync: sign-in token response is missing the URL or token');
    const endpoint = String(response?.data?.powersync_url || '').trim().replace(/\/+$/, '');
    return {
      endpoint,
      token: response.data.token,
    };
  }
}