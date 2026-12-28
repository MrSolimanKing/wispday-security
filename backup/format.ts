// The WispDay backup file (.zip). Shared by the exporter (src/backup) and the importer
// (src/import/sources/wispday). Change BACKUP_FORMAT_VERSION only together with the reader.
//
//   WispDay-Backup-2026-10-31.zip
//   ├── manifest.json            never encrypted: format, dates, counts, password parameters
//   ├── collections.json(.wdb)   your collections (name, icon, colour)
//   ├── entries/000.json(.wdb)   500 entries per file
//   ├── photos/<id>.jpg(.wdb)
//   ├── voice/<id>.m4a(.wdb)
//   ├── videos/<id>.mp4|.mov      plain backup: the playable video
//   ├── videos/<id>.wdc2          password backup: the app's own encrypted file (see below)
//   ├── documents/<id>.pdf
//   └── documents/<id>.wdc2
//
// With a password every file except manifest.json ends in ".wdb" and is sealed (see password.ts):
//   - media .wdb files hold the sealed bytes,
//   - JSON .wdb files hold the sealed bytes as base64 text (so they can be read as text).
// Videos and PDFs in a password backup are NOT re-sealed: they are copied as the
// app's own chunked encrypted file (.wdc2, AES-GCM), and the file's key is stored
// in its entry inside the sealed entries JSON. Only the password opens it, and a
// 1 GB video never has to be decrypted or held in memory.
// Without a password the zip is plain and readable by anything.
//
// formatVersion 2 = the backup contains videos or PDFs (older apps say "update").

export const BACKUP_FORMAT = 'wispday-backup';
/** Highest version this app reads. Backups with only photos / voice are still written as 1. */
export const BACKUP_FORMAT_VERSION = 2;
export const BACKUP_FORMAT_VERSION_BASIC = 1;
export const WDC2_EXT = '.wdc2';
export const MANIFEST_PATH = 'manifest.json';
export const SEALED_SUFFIX = '.wdb';
export const ENTRIES_PER_CHUNK = 500;

export type BackupMediaKind = 'image' | 'voice' | 'video' | 'document' | 'audio' | 'file';

export const MEDIA_FOLDER: Record<BackupMediaKind, string> = { image: 'photos', voice: 'voice', video: 'videos', document: 'documents', audio: 'audio', file: 'files' };
export const MEDIA_EXT: Record<BackupMediaKind, string> = { image: '.jpg', voice: '.m4a', video: '.mp4', document: '.pdf', audio: '.m4a', file: '.bin' };

export interface BackupEncryption {
  method: 'aes-256-gcm';
  kdf: 'pbkdf2-sha256';
  iterations: number;
  salt: string; // base64
  /** A known text sealed with the key – lets the importer say "wrong password" before reading anything else. */
  check: string; // base64 of a sealed blob
}

export interface BackupManifest {
  format: typeof BACKUP_FORMAT;
  formatVersion: number;
  backupId: string; // random – identifies this file (resume / "same file" check)
  createdAt: string;
  app: { name: 'WispDay'; version?: string };
  encryption: BackupEncryption | null;
  counts: {
    entries: number;
    photos: number;
    voice: number;
    videos: number;
    documents?: number;
    files?: number;
    replies?: number;
    habits?: number;
    habitLogs?: number;
    goals?: number;
    missingMedia: number;
    collections: number;
  };
  firstDate: string | null;
  lastDate: string | null;
  files: { collections: string; entries: string[]; habits?: string; goals?: string };
}

export interface BackupCollection {
  id: string;
  name: string;
  description?: string;
  icon?: string;
  color?: string;
  order?: number;
}

export interface BackupDrawingRef {
  id: string;
  format: string;
  /** Path inside the zip (drawings/<id>.bin(.wdb)), or null if unavailable. */
  file: string | null;
  missingReason?: string;
}

/** A suggestion card's picture (art, icon, photo…), decrypted into the backup (sealed in a password backup). */
export interface BackupCardImage {
  ref: string;
  /** Path inside the zip (cards/<mediaId>-<n>.bin(.wdb)), or null if it couldn't be read. */
  file: string | null;
}

/**
 * A suggestion card (src/cards). The media itself is its poster picture (kind 'image'), so app
 * versions that don't know cards restore it as a photo. `data` is the card's readable content.
 */
export interface BackupCard {
  data: Record<string, any>;
  images?: BackupCardImage[];
}

/** A Live Photo's short video (src/livePhotos), a companion file like a drawing's strokes. */
export interface BackupLive {
  id: string;
  /** Plain .mov/.mp4, or the app's own encrypted .wdc2 file (password backups, with `key`). null = unavailable. */
  file: string | null;
  missingReason?: string;
  encFormat?: 'wdc2';
  /** Raw key (base64) of the .wdc2 file. Only ever inside a SEALED entries file. */
  key?: string;
  duration?: number;
  width?: number;
  height?: number;
}

export interface BackupMedia {
  id: string; // the media id in the app that made the backup
  kind: BackupMediaKind;
  /** Path inside the zip, or null when the file couldn't be included (see `missingReason`). */
  file: string | null;
  missingReason?: string;
  width?: number;
  height?: number;
  duration?: number;
  createdAt?: string;
  /** PDFs. */
  pageCount?: number;
  /** File attachments (type: 'file'): decrypted original display name, extension, and size. */
  fileName?: string;
  fileExt?: string;
  size?: number;
  /** Editable drawings (type: 'image' with companion PencilKit stroke file). */
  isPainting?: boolean;
  drawing?: BackupDrawingRef;
  /** 'wdc2': `file` is the app's encrypted file; `key` (password backups only) opens it. */
  encFormat?: 'wdc2';
  /** Raw key (base64) of a .wdc2 file. Only ever inside a SEALED entries file. */
  key?: string;
  /** Where it shows in the text (src/inlineMedia): after the text's N-th line; absent = gallery. */
  placedAfter?: number;
  /** Inside that paragraph: "<placedAfter>:<characters>" (src/inlineMedia/insideParagraph.ts). Older readers ignore it. */
  placedIn?: string;
  /** Suggestion card (kind 'image' = its poster). Older apps ignore this and restore the poster as a photo. */
  card?: BackupCard;
  /** Live Photo video. Older apps ignore this and restore the still photo. */
  live?: BackupLive;
}

/** A place added to an entry like a photo (a map card, src/inlineMedia/placeMedia.ts). Readable only inside the backup. */
export interface BackupPlace {
  id: string;
  location: Record<string, any>;
  placedAfter?: number;
  /** Inside that paragraph: "<placedAfter>:<characters>" (src/inlineMedia/insideParagraph.ts). Older readers ignore it. */
  placedIn?: string;
}

export interface BackupReply {
  id: string;
  content: string;
  timestamp: string;
}

export interface BackupEntry {
  id: string; // the entry id in the app that made the backup
  timestamp: string; // ISO
  content: string; // markdown
  starred: boolean;
  mood: number; // 0 = none, 1–6
  moodIntensity?: number;
  moodEnergy?: number;
  notes?: string;
  weather?: Record<string, any> | null;
  /** The entry's place (EntryLocation). Inside a password backup it is sealed with the rest of the file. */
  location?: Record<string, any> | null;
  fontFamily?: string;
  fontColor?: string;
  collections: string[]; // BackupCollection ids
  media: BackupMedia[];
  /** Places added to the entry (map cards), several allowed. Older apps ignore this. */
  places?: BackupPlace[];
  replies?: BackupReply[];
}

export interface BackupHabit {
  id: string;
  title: string;
  description?: string;
  emoji?: string | null;
  color?: string | null;
  category?: string | null;
  goal_type?: string | null;
  target_value?: number | null;
  target_unit?: string | null;
  completion_method?: string | null;
  current_streak?: number | null;
  best_streak?: number | null;
  frequency_type?: string | null;
  frequency_days?: string | null;
  frequency_count?: number | null;
  reminder_enabled?: number | null;
  reminder_times?: string | null;
  start_date?: string | null;
  status?: string | null;
  notes?: string | null;
  quick_increments?: string | null;
  pinned?: number | null;
  pinned_at?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
}

export interface BackupHabitLog {
  id: string;
  habit_id: string;
  date: string;
  completed?: number | null;
  value_achieved?: number | null;
  completed_at?: string | null;
  snapshot?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
}

export interface BackupHabitsFile {
  habits: BackupHabit[];
  logs: BackupHabitLog[];
}

export interface BackupGoal {
  id: string;
  title: string;
  description?: string;
  created_at?: string | null;
  updated_at?: string | null;
  category?: string | null;
  tags?: string | null;
  priority?: string | null;
  status?: string | null;
  pause_reason?: string | null;
  has_deadline?: number | null;
  deadline?: string | null;
  deadline_extended_count?: number | null;
  is_overdue?: number | null;
  finished_at?: string | null;
  progress_percent?: number | null;
  progress_type?: string | null;
  /** JSON array of milestones with decrypted `title` fields. */
  milestones?: any[];
  why_statement?: string | null;
  success_criteria?: string | null;
  obstacles?: string | null;
  resources?: string | null;
  automatic_reminders_enabled?: number | null;
  midpoint_reminder_sent?: number | null;
  final_push_reminder_sent?: number | null;
  manual_reminders?: string | null;
  energy_level?: string | null;
  blockers?: string | null;
  linked_entry_ids?: string | null;
  linked_habit_ids?: string | null;
  parent_goal_id?: string | null;
  sub_goal_ids?: string | null;
  depends_on_goal_ids?: string | null;
  is_reactivation?: number | null;
  original_goal_id?: string | null;
  snapshot_history?: string | null;
  completion_reflection?: string | null;
  difficulty_rating?: number | null;
  lessons_learned?: string | null;
  is_template?: number | null;
  template_source_id?: string | null;
  estimated_duration?: number | null;
  actual_duration?: number | null;
}

export const mediaPath = (kind: BackupMediaKind, id: string, sealed: boolean) =>
  `${MEDIA_FOLDER[kind]}/${id}${MEDIA_EXT[kind]}${sealed ? SEALED_SUFFIX : ''}`;
export const drawingPath = (id: string, sealed: boolean) =>
  `drawings/${id}.bin${sealed ? SEALED_SUFFIX : ''}`;
export const cardImagePath = (mediaId: string, n: number, sealed: boolean) =>
  `cards/${mediaId}-${n}.bin${sealed ? SEALED_SUFFIX : ''}`;
/** Videos / PDFs / files: plain file with its real extension, or the app's encrypted .wdc2 file. */
export const fileMediaPath = (kind: BackupMediaKind, id: string, ext: string) => `${MEDIA_FOLDER[kind]}/${id}${ext}`;
export const entriesChunkPath = (i: number, sealed: boolean) => `entries/${String(i).padStart(3, '0')}.json${sealed ? SEALED_SUFFIX : ''}`;
export const collectionsPath = (sealed: boolean) => `collections.json${sealed ? SEALED_SUFFIX : ''}`;
export const habitsPath = (sealed: boolean) => `habits.json${sealed ? SEALED_SUFFIX : ''}`;
export const goalsPath = (sealed: boolean) => `goals.json${sealed ? SEALED_SUFFIX : ''}`;

export const isBackupManifest = (x: any): x is BackupManifest =>
  !!x && x.format === BACKUP_FORMAT && typeof x.formatVersion === 'number' && Array.isArray(x.files?.entries);
