/**
 * Maximum Security: reminders that are already planned carry no names. iOS keeps planned and shown notifications
 * readable on the phone, and shows them on the lock screen. New ones are planned without names from the start
 * (Goals-/HabitsNotificationService); this rewrites the ones from before Maximum Security was turned on, or from an
 * older version. Times, repeats and what a tap opens stay the same.
 */
import notifee, { RepeatFrequency, type TimestampTrigger } from '@notifee/react-native';
import i18next from 'i18next';

type Kind = 'goal_reminder' | 'habit_reminder';

export function quietWords(kind: Kind): { title: string; body: string } {
  const t = (key: string, d: string) => String(i18next.t(key, { defaultValue: d }));
  return {
    title: kind === 'goal_reminder' ? t('texts:SAVING:GOAL_REMINDER', 'Time for your goal') : t('texts:HABITS_LOOK:PUSH_TITLE', 'Time for your habit'),
    body: t('texts:HABITS_LOOK:PUSH_HIDDEN', 'Tap to open WispDay'),
  };
}

const DAY = 86_400_000;
/** A repeating one whose first time has passed: its next time (a past time is refused). Null = it was a single one. */
export function nextTime(at: number, repeat: RepeatFrequency | undefined, now: number): number | null {
  if (at > now) return at;
  const days = repeat === RepeatFrequency.DAILY ? 1 : repeat === RepeatFrequency.WEEKLY ? 7 : 0;
  if (!days) return null;
  const next = new Date(at);
  next.setDate(next.getDate() + days * Math.floor((now - at) / (days * DAY))); // calendar days: the hour stays when the clocks change
  while (next.getTime() <= now) next.setDate(next.getDate() + days);
  return next.getTime();
}

let running = false;
export async function hideNamesInPlannedReminders(now = Date.now()): Promise<number> {
  if (running) return 0;
  running = true;
  let changed = 0;
  try {
    for (const { notification: n, trigger } of await notifee.getTriggerNotifications()) {
      const kind = n.data?.type as Kind;
      if (!n.id || (kind !== 'goal_reminder' && kind !== 'habit_reminder')) continue;
      const words = quietWords(kind);
      if (n.title === words.title && n.body === words.body) continue;
      const old = trigger as TimestampTrigger;
      const timestamp = nextTime(Number(old.timestamp), old.repeatFrequency, now);
      try {
        // The same id replaces it. Fails: the old one stays, a reminder is never lost.
        if (timestamp !== null) { await notifee.createTriggerNotification({ ...n, ...words, subtitle: undefined }, { ...old, timestamp }); changed++; }
      } catch (e) { console.warn('[Reminders] name not hidden', e); }
    }
    for (const { notification: n, id } of await notifee.getDisplayedNotifications()) {
      const kind = n?.data?.type as Kind;
      if ((kind !== 'goal_reminder' && kind !== 'habit_reminder') || n.title === quietWords(kind).title) continue;
      const shown = id ?? n.id;
      if (shown) await notifee.cancelDisplayedNotifications([shown]).catch(() => {});
    }
  } catch (e) {
    console.warn('[Reminders] planned ones could not be read', e);
  } finally { running = false; }
  return changed;
}
