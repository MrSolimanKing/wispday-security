/** Nothing private is stored or sent in plain text. The REAL EncryptionMiddleware, outgoingSeal and ServerConnector. */
const mockKeychain = new Map<string, string>();
const mockSettings = new Map<string, any>();
const mockApp = new Map<string, any>();
const mockCrypto = { broken: 0, calls: 0 };
jest.mock('react-native-quick-crypto', () => {
  const c = require('crypto');
  return { __esModule: true, default: { ...c, randomBytes: c.randomBytes, createHash: c.createHash, hkdfSync: c.hkdfSync, createDecipheriv: c.createDecipheriv,
    createCipheriv: (...a: any[]) => { mockCrypto.calls++; if (mockCrypto.broken > 0) { mockCrypto.broken--; throw new Error('native crypto failed'); } return c.createCipheriv(...a); } } };
});
jest.mock('expo-secure-store', () => ({ WHEN_UNLOCKED_THIS_DEVICE_ONLY: 1,
  getItemAsync: async (k: string) => mockKeychain.get(k) ?? null, setItemAsync: async (k: string, v: string) => { mockKeychain.set(k, v); }, deleteItemAsync: async (k: string) => { mockKeychain.delete(k); } }));
jest.mock('react-native-mmkv', () => ({ createMMKV: () => ({ getBoolean: (k: string) => mockSettings.get(k), getNumber: (k: string) => mockSettings.get(k), getString: (k: string) => mockSettings.get(k),
  set: (k: string, v: any) => mockSettings.set(k, v), remove: (k: string) => mockSettings.delete(k) }) }));
jest.mock('react-native-nitro-buffer', () => ({ Buffer }));
jest.mock('react-native-nitro-file-system', () => ({ __esModule: true, default: {}, Paths: {} }));
jest.mock('../../storage/AppStorage', () => ({ appStorage: { getBoolean: (k: string) => mockApp.get(k), getString: (k: string) => mockApp.get(k) } }));
jest.mock('../../startup/launchKeychain', () => ({ launchKeychain: async () => null }));
jest.mock('../fastDbKeys', () => ({ FAST_KEYS_SLOT: 'fast', deleteFastKeys: async () => {}, forgetFastKeysInMemory: () => {}, seedFastKeys: () => {} }));
const mockRequest = jest.fn();
jest.mock('../../api/client', () => ({ __esModule: true, default: { request: (...a: any[]) => mockRequest(...a) } }));
jest.mock('@powersync/react-native', () => ({ UpdateType: { PUT: 'PUT', PATCH: 'PATCH', DELETE: 'DELETE' } }));
jest.mock('../../utils/startupTimings', () => ({ logStartup: () => {}, markWork: () => {} }));
jest.mock('../sync/syncRecorder', () => ({ rec: () => {}, scrub: (x: any) => x, shortId: (x: any) => x, syncRecorderOn: () => false }));

import { encryptionService as s, ENCRYPTION_FAILED } from '../../middleware/EncryptionMiddleware';
import { looksLikeEncryptedBundle } from '../../utils/encryptionSetupGuard';
import { encodeLocation } from '../../utils/location/locationCodec';
import { sealOutgoing } from '../outgoingSeal';
import { ServerConnector } from '../ServerConnector';

const SECRET = 'my private words';
const signIn = () => { mockApp.set('auth_token', 't'); mockApp.set('user_data', JSON.stringify({ id: 'u1', is_encrypted: true })); };
const op = (clientId: number, table: string, kind: string, opData?: any) => ({ clientId, table, op: kind, id: `row${clientId}`, opData });
const database = (crud: any[]) => {
  const db = { left: [...crud], getCrudBatch: async (n: number) => (db.left.length ? { crud: db.left.slice(0, n), complete: async () => { db.left = db.left.slice(Math.min(n, db.left.length)); } } : null),
    getNextCrudTransaction: async () => (db.left.length ? { crud: db.left, complete: async () => { db.left = []; } } : null) };
  return db;
};
const sent = () => JSON.stringify(mockRequest.mock.calls);

beforeEach(async () => {
  for (const m of ['log', 'warn', 'error'] as const) jest.spyOn(console, m).mockImplementation(() => {});
  mockKeychain.clear(); mockSettings.clear(); mockApp.clear(); mockCrypto.broken = 0;
  mockRequest.mockReset().mockResolvedValue({ data: { results: [] } });
  s.lockMemory();
  await s.getOrGenerateDeviceKey();
});
const withAccount = async () => { expect((await s.generateMasterKey()).success).toBe(true); signIn(); };

describe('saving', () => {
  test('encryption fails once: tried again, encrypted', async () => {
    await withAccount(); mockCrypto.broken = 1;
    expect(s.decrypt(s.seal(SECRET))).toBe(SECRET);
  });
  test('encryption fails for good: an error, never the words themselves', async () => {
    await withAccount(); mockCrypto.broken = 99;
    expect(() => s.seal(SECRET)).toThrow(ENCRYPTION_FAILED);
    expect(() => s.encrypt(SECRET)).toThrow(ENCRYPTION_FAILED);
    expect(s.encryptOrNull(SECRET)).toBeNull();
    expect(() => encodeLocation({ latitude: 1, longitude: 2 } as any)).toThrow();
  });
  test("the account's key is gone from memory: an error", async () => {
    await withAccount(); s.lockMemory();
    expect(() => s.seal(SECRET)).toThrow('ACCOUNT_KEY_MISSING'); expect(s.encryptOrNull(SECRET)).toBeNull();
  });
  test('the Keychain has no key for this account and no phone key either: still never plain', async () => {
    await withAccount(); s.lockMemory(); (s as any).masterKeyRead = 'missing';
    expect(() => s.seal(SECRET)).toThrow('ACCOUNT_KEY_MISSING');
  });
  test('a guest: with the phone key; without any key the words stay as they are (encrypted database on the phone)', async () => {
    expect(looksLikeEncryptedBundle(s.seal(SECRET))).toBe(true);
    s.lockMemory(); expect(s.seal(SECRET)).toBe(SECRET);
  });
  test('nothing to encrypt stays nothing', async () => {
    await withAccount(); expect(s.seal(undefined)).toBeUndefined(); expect(s.seal(null)).toBeNull(); expect(s.decrypt(s.seal(''))).toBe('');
  });
  test('all kinds of text come back exactly', async () => {
    await withAccount();
    for (const t of ['a:b:c', '10:30:00', 'https://x.y:80/z', '🧠👨‍👩‍👧', 'مرحبا', '日本語', '\n\t ', 'x'.repeat(300_000)]) expect(s.decrypt(s.seal(t))).toBe(t);
  });
});

describe('the last check before upload', () => {
  const guestRows = () => [
    op(1, 'habits', 'PUT', { title: SECRET, description: SECRET, emoji: 'x', target_value: 1 }),
    op(2, 'goals', 'PUT', { title: SECRET, description: SECRET, why_statement: SECRET, milestones: JSON.stringify([{ id: 1, title: SECRET, done: false }]) }),
    op(3, 'collections', 'PUT', { name: SECRET, description: `${SECRET}|{"hide":true}` }),
    op(4, 'daily_habit_logs', 'PUT', { habit_id: 'h', completed: 1, snapshot: JSON.stringify({ targetValue: 1, note: SECRET }) }),
    op(5, 'items', 'PUT', { content: s.seal(SECRET), notes: SECRET, categories: JSON.stringify([SECRET]), location: JSON.stringify({ latitude: 1, city: SECRET }), media_items: JSON.stringify([{ id: 'p', placeData: JSON.stringify({ city: SECRET }), cardData: SECRET }]) }),
    op(6, 'item_replies', 'PUT', { item_id: 'row5', content: SECRET }),
  ];
  const opened = (ops: any[]) => ops.map((o) => o.data);

  test('what a guest wrote before signing up: every private field arrives encrypted with the ACCOUNT key', async () => {
    const crud = guestRows(); await withAccount();
    await new ServerConnector().uploadData(database(crud) as any);
    expect(mockRequest).toHaveBeenCalledTimes(1);
    expect(sent()).not.toContain(SECRET);
    const [habit, goal, coll, log, item, reply] = opened(mockRequest.mock.calls[0][0].data.ops);
    // Another phone: the same account key, but not this phone's own key.
    (s as any).extractedDeviceKey = null;
    for (const v of [habit.title, habit.description, goal.title, goal.why_statement, coll.name, item.content, item.notes, reply.content]) expect(s.decrypt(v)).toBe(SECRET);
    const parsed = (v: any) => (typeof v === 'string' ? JSON.parse(v) : v);
    expect(s.decrypt(parsed(goal.milestones)[0].title)).toBe(SECRET);
    expect(parsed(goal.milestones)[0].done).toBe(false);
    expect(s.decrypt(parsed(log.snapshot).note)).toBe(SECRET); expect(parsed(log.snapshot).targetValue).toBe(1);
    const media = Object.values(item).map((v) => { try { return parsed(v); } catch { return null; } }).find((v: any) => Array.isArray(v) && v[0]?.id === 'p') as any;
    expect(JSON.parse(s.decrypt(media[0].placeData)).city).toBe(SECRET); expect(s.decrypt(media[0].cardData)).toBe(SECRET);
    expect(habit.emoji).toBe('x');
  });

  test('an older server without the batch address: the same, one by one', async () => {
    const crud = guestRows(); await withAccount();
    mockRequest.mockImplementation(async (r: any) => { if (r.url.includes('batch')) throw { response: { status: 404 } }; return { data: {} }; });
    const db = database(crud); await new ServerConnector().uploadData(db as any);
    expect(db.left).toHaveLength(0); expect(sent()).not.toContain(SECRET);
  });

  test('no key: nothing is sent, nothing leaves the list; with the key everything goes', async () => {
    await withAccount(); s.lockMemory();
    const db = database([op(1, 'habits', 'PATCH', { title: SECRET }), op(2, 'items', 'PATCH', { starred: 1 })]);
    const c = new ServerConnector();
    await expect(c.uploadData(db as any)).rejects.toThrow('ACCOUNT_KEY_MISSING');
    expect(mockRequest).not.toHaveBeenCalled(); expect(db.left).toHaveLength(2);
    expect(await s.autoUnlock()).toBe(true); await c.uploadData(db as any);
    expect(db.left).toHaveLength(0); expect(sent()).not.toContain(SECRET);
  });

  test('encryption broken: held back, then sent', async () => {
    await withAccount(); const db = database([op(1, 'collections', 'PUT', { name: SECRET })]); const c = new ServerConnector();
    mockCrypto.broken = 2; await expect(c.uploadData(db as any)).rejects.toThrow(ENCRYPTION_FAILED);
    expect(mockRequest).not.toHaveBeenCalled(); expect(db.left).toHaveLength(1);
    await c.uploadData(db as any); expect(db.left).toHaveLength(0);
  });

  test('offline: stays in the list', async () => {
    await withAccount(); const db = database([op(1, 'habits', 'PUT', { title: SECRET })]);
    mockRequest.mockRejectedValue(new Error('Network Error')); await new ServerConnector().uploadData(db as any);
    expect(db.left).toHaveLength(1); expect(sent()).not.toContain(SECRET);
  });

  test('what is already right is not touched: same values, no second encryption', async () => {
    await withAccount();
    const data = { content: s.seal(SECRET), notes: '', location: null, categories: 'WLC1~abc', starred: 1, media_items: '[]', extra_media: '{not json', font_family: 'plain' };
    expect(sealOutgoing('items', data, s.outgoingKeys)).toBe(data);
    expect(sealOutgoing('items', { content: '🔒 Locked' }, s.outgoingKeys)).toEqual({ content: '🔒 Locked' });
    expect(sealOutgoing('collection_items', { item_id: 'x' }, s.outgoingKeys)).toEqual({ item_id: 'x' });
    expect(sealOutgoing('items', undefined, s.outgoingKeys)).toBeUndefined();
  });

  test("text of a key this phone doesn't have goes as it is (never damaged)", async () => {
    await withAccount(); const foreign = s.seal(SECRET);
    mockKeychain.clear(); s.lockMemory(); await s.getOrGenerateDeviceKey(); await s.generateMasterKey();
    expect(sealOutgoing('items', { content: foreign }, s.outgoingKeys)).toEqual({ content: foreign });
  });

  test('a text that only looks a bit like an encrypted one is encrypted', async () => {
    await withAccount(); const out = sealOutgoing('items', { content: 'Dinner: 19:30' }, s.outgoingKeys);
    expect(s.decrypt(out.content)).toBe('Dinner: 19:30');
  });

  test('a placeholder never reaches the server over the real words, plain or encrypted', async () => {
    await withAccount(); const real = s.seal(SECRET);
    for (const t of ['🔒 Locked', '🚫 Unreadable', '⚠️ Corrupted', '⚠️ Invalid Data', '🔐 Locked']) for (const v of [t, s.seal(t)]) {
      expect(sealOutgoing('items', { content: v, notes: real, starred: 1 }, s.outgoingKeys, true)).toEqual({ notes: real, starred: 1 });
      expect(sealOutgoing('item_replies', { content: v }, s.outgoingKeys, true)).toEqual({});
      expect(sealOutgoing('habits', { title: v, color: 'red' }, s.outgoingKeys, true)).toEqual({ color: 'red' });
      expect(sealOutgoing('goals', { milestones: JSON.stringify([{ id: '1', title: v }]), progress_percent: 50 }, s.outgoingKeys, true)).toEqual({ progress_percent: 50 });
    }
    const fine = { content: real, notes: '', categories: 'WLC1~abc' };
    expect(sealOutgoing('items', fine, s.outgoingKeys, true)).toBe(fine);
    // The same through the real upload.
    mockRequest.mockClear();
    await new ServerConnector().uploadData(database([op(1, 'items', 'PATCH', { content: '🚫 Unreadable', starred: 1 })]) as any);
    expect(sent()).not.toContain('Unreadable'); expect(mockRequest.mock.calls[0][0].data.ops[0].data.starred).toBe(true);
  });

  test('2,000 changes at once stay fast', async () => {
    await withAccount(); const rows = Array.from({ length: 2_000 }, (_, i) => ({ content: s.seal(`${SECRET} ${i}`.repeat(20)) }));
    const t = Date.now(); rows.forEach((r) => sealOutgoing('items', r, s.outgoingKeys)); expect(Date.now() - t).toBeLessThan(1_500);
  });
});

test('no code falls back to the plain text any more', () => {
  const fs = require('fs'); const path = require('path'); const found: string[] = [];
  const walk = (dir: string) => fs.readdirSync(dir, { withFileTypes: true }).forEach((e: any) => {
    const f = path.join(dir, e.name);
    if (e.isDirectory()) { if (!/__tests__|_to_delete/.test(e.name)) walk(f); return; }
    if (!/\.(ts|tsx)$/.test(e.name)) return;
    fs.readFileSync(f, 'utf8').split('\n').forEach((line: string, i: number) => {
      if (!/^\s*(\/\/|\*)/.test(line) && /encryptionService\.encrypt(OrNull)?\(.*\)\s*(\|\||\?\?)(?!\s*(undefined|null)\b)/.test(line)) found.push(`${f}:${i + 1}`);
    });
  });
  walk(path.join(__dirname, '../..')); expect(found).toEqual([]);
});
