import { encryptionService } from '../middleware/EncryptionMiddleware';
import { powerSync } from '../database/AppDatabase';
import { UploadQueueManager } from '../utils/UploadQueueManager';
import { safeInserts } from '../saving/entrySafety';
import { reencryptLocation } from '../utils/location/locationCodec';
import { isDecryptErrorText } from '../utils/decryptErrorText';
import { looksLikeEncryptedBundle, safeMigrateField } from '../utils/encryptionSetupGuard';

export const migrateLocalDataToEncrypted = async () => {
  console.log("🔒 Starting Migration: Guest Keys -> Master Keys...");

  // Safety invariant: NEVER migrate unless the master key is unlocked in RAM AND
  // the device key is loaded (so guest-encrypted rows can be decrypted cleanly).
  if (!encryptionService.hasUnlockedMasterKey) {
    throw new Error('MASTER_KEY_NOT_LOADED: Cannot migrate guest data without an active master key.');
  }
  await encryptionService.getOrGenerateDeviceKey();
  // New entries and replies still on their way into the database belong to it too.
  try { await safeInserts.flush(); } catch (e) { console.warn('[Migration] waiting rows', e); }

  try {
    // 1. FETCH ALL DATA FIRST (Read-only, completely safe from crashes)
    console.log("🔒 Fetching all local data for migration...");
    const [itemsResult, repliesResult, goalsResult, habitsResult, collectionsResult] = await Promise.all([
      powerSync.getAll<any>('SELECT * FROM items WHERE deleted_at IS NULL'),
      powerSync.getAll<any>('SELECT * FROM item_replies WHERE deleted_at IS NULL'),
      powerSync.getAll<any>('SELECT * FROM goals WHERE deleted_at IS NULL'),
      powerSync.getAll<any>('SELECT * FROM habits WHERE deleted_at IS NULL'),
      powerSync.getAll<any>('SELECT * FROM collections WHERE deleted_at IS NULL')
    ]);

    // 2. PERFORM ALL WRITES IN A SINGLE TRANSACTION
    // If the phone dies anywhere inside this block, SQLite abandons the transaction 
    // and the database remains exactly as it was before the migration started.
    await powerSync.writeTransaction(async (tx) => {
      
      const dec = (txt: string) => encryptionService.decrypt(txt);
      // null = leave this field as it is (it is encrypted before it is sent: outgoingSeal.ts), never stop the whole migration.
      const enc = (txt: string) => encryptionService.encryptOrNull(txt);
      const migrateText = <T extends string | null | undefined>(txt: T): T =>
        safeMigrateField(txt, dec, enc);

      // --- 1. MIGRATE ITEMS ---
      if (itemsResult.length > 0) {
        console.log(`🔒 Migrating ${itemsResult.length} Items...`);
        for (const row of itemsResult) {
          const newEncryptedContent = migrateText(row.content || '');
          const newEncryptedNotes = migrateText(row.notes || '');

          // Migrate Categories
          let newEncryptedCategories = row.categories;
          if (row.categories) {
             newEncryptedCategories = migrateText(row.categories);
          }

          let migratedMediaJson = row.media_items;
          if (row.media_items && row.media_items !== '[]') {
            try {
              const mediaArray = JSON.parse(row.media_items);
              const updatedMediaArray = mediaArray.map((m: any) => {
                let next = m;
                if (m.encryptedDek && m.dekIv && m.dekTag) {
                  const dekBuffer = encryptionService.unwrapDEK(m.encryptedDek, m.dekIv, m.dekTag);
                  if (dekBuffer) {
                    const newWrapped = encryptionService.wrapDEK(dekBuffer);
                    if (newWrapped) {
                      next = {
                        ...next,
                        encryptedDek: newWrapped.encrypted_dek,
                        dekIv: newWrapped.dek_iv,
                        dekTag: newWrapped.dek_tag,
                      };
                    }
                  }
                }
                if (m.drawing?.encryptedDek && m.drawing?.dekIv && m.drawing?.dekTag) {
                  const drawingDek = encryptionService.unwrapDEK(m.drawing.encryptedDek, m.drawing.dekIv, m.drawing.dekTag);
                  if (drawingDek) {
                    const newDrawingWrapped = encryptionService.wrapDEK(drawingDek);
                    if (newDrawingWrapped) {
                      next = {
                        ...next,
                        drawing: {
                          ...m.drawing,
                          encryptedDek: newDrawingWrapped.encrypted_dek,
                          dekIv: newDrawingWrapped.dek_iv,
                          dekTag: newDrawingWrapped.dek_tag,
                        },
                      };
                    }
                  }
                }
                if (typeof m.placeData === 'string' && m.placeData) {
                  const newPlaceData = migrateText(m.placeData);
                  if (newPlaceData !== m.placeData) next = { ...next, placeData: newPlaceData };
                }
                // A Live Photo's video: its DEK, like a drawing's strokes.
                if (m.live?.encryptedDek && m.live?.dekIv && m.live?.dekTag) {
                  const liveDek = encryptionService.unwrapDEK(m.live.encryptedDek, m.live.dekIv, m.live.dekTag);
                  if (liveDek) {
                    const w = encryptionService.wrapDEK(liveDek);
                    if (w) next = { ...next, live: { ...m.live, encryptedDek: w.encrypted_dek, dekIv: w.dek_iv, dekTag: w.dek_tag } };
                  }
                }
                // Suggestion cards: their data (guest = plain JSON) and their pictures' DEKs.
                if (typeof m.cardData === 'string' && m.cardData) {
                  const newCardData = migrateText(m.cardData);
                  if (newCardData !== m.cardData) next = { ...next, cardData: newCardData };
                }
                if (Array.isArray(m.cardImages) && m.cardImages.length) {
                  next = {
                    ...next,
                    cardImages: m.cardImages.map((im: any) => {
                      if (!im?.encryptedDek || !im?.dekIv || !im?.dekTag) return im;
                      const dek = encryptionService.unwrapDEK(im.encryptedDek, im.dekIv, im.dekTag);
                      if (!dek) return im;
                      const w = encryptionService.wrapDEK(dek);
                      return w ? { ...im, encryptedDek: w.encrypted_dek, dekIv: w.dek_iv, dekTag: w.dek_tag } : im;
                    }),
                  };
                }
                if (typeof m.encName === 'string' && m.encName) {
                  const newEncName = migrateText(m.encName);
                  if (newEncName !== m.encName) next = { ...next, encName: newEncName };
                }
                return next;
              });
              migratedMediaJson = JSON.stringify(updatedMediaArray);
            } catch (e) {
              console.warn("Failed to migrate media_items for row", row.id);
            }
          }

          // Migrate Location (guest plain JSON -> encrypted with Master Key).
          // null = empty or unreadable -> COALESCE keeps the current value untouched.
          const newLocation = reencryptLocation(row.location) ?? null;

          await tx.execute(
            `UPDATE items 
             SET content = ?, notes = ?, categories = ?, media_items = ?,
                 location = COALESCE(?, location), _metadata = ?
             WHERE id = ?`,
            [
              newEncryptedContent, newEncryptedNotes, newEncryptedCategories, migratedMediaJson,
              newLocation,
              JSON.stringify({ ...JSON.parse(row._metadata || '{}'), content_ts: Date.now() }),
              row.id 
            ]
          ); 
        }
      }

      // --- 2. MIGRATE ITEM REPLIES ---
      if (repliesResult.length > 0) {
        console.log(`🔒 Migrating ${repliesResult.length} Replies...`);
        for (const row of repliesResult) {
          const newEncryptedContent = migrateText(row.content || '');

          await tx.execute(
            `UPDATE item_replies SET content = ? WHERE id = ?`,
            [newEncryptedContent, row.id]
          );
        } 
      }

      // --- 3. MIGRATE GOALS ---
      if (goalsResult.length > 0) {
        console.log(`🔒 Migrating ${goalsResult.length} Goals...`);
        for (const row of goalsResult) {
          const newTitle = migrateText(row.title);
          const newDesc = migrateText(row.description);

          let newMilestonesStr = row.milestones;
          if (row.milestones) {
            try { 
               const decMilestones = looksLikeEncryptedBundle(row.milestones)
                 ? dec(row.milestones)
                 : row.milestones;
               if (!isDecryptErrorText(decMilestones)) {
                 const parsed = JSON.parse(decMilestones);
                 if (Array.isArray(parsed)) {
                   const updated = parsed.map((m: any) => ({
                     ...m,
                     title: migrateText(m.title),
                   }));
                   newMilestonesStr = JSON.stringify(updated);
                 }
               }
            } catch(e) {}
          }

          await tx.execute(
            `UPDATE goals SET 
              title = ?, description = ?, milestones = ?, why_statement = COALESCE(?, why_statement),
              _metadata = ?
             WHERE id = ?`,
            [
              newTitle, newDesc, newMilestonesStr, row.why_statement ? migrateText(row.why_statement) : null,
              JSON.stringify({ ...JSON.parse(row._metadata || '{}'), updated_at_ts: Date.now() }),
              row.id
            ]
          );
        }
      }

      // --- 4. MIGRATE HABITS ---
      if (habitsResult.length > 0) {
        console.log(`🔒 Migrating ${habitsResult.length} Habits...`);
        for (const row of habitsResult) {
          const newTitle = migrateText(row.title);
          const newDesc = migrateText(row.description);

          await tx.execute(
            `UPDATE habits SET 
              title = ?, description = ?, 
              _metadata = ?
             WHERE id = ?`,
            [
              newTitle, newDesc, 
              JSON.stringify({ ...JSON.parse(row._metadata || '{}'), updated_at_ts: Date.now() }),
              row.id
            ]
          );
        }
      }

      // --- 5. MIGRATE COLLECTIONS ---
      if (collectionsResult.length > 0) {
        console.log(`🔒 Migrating ${collectionsResult.length} Collections...`);
        for (const row of collectionsResult) {
          const newName = migrateText(row.name);
          const newDesc = migrateText(row.description);

          await tx.execute(
            `UPDATE collections SET 
              name = ?, description = ?, 
              _metadata = ?
             WHERE id = ?`,
            [
              newName, newDesc, 
              JSON.stringify({ ...JSON.parse(row._metadata || '{}'), updated_at_ts: Date.now() }),
              row.id
            ]
          ); 
        }
      }
    });

    console.log("✅ Database tables migrated successfully.");

  } catch (e) {
    console.error("❌ Failed to migrate database tables. Rolling back transaction.", e);
    // Re-throw so the calling function knows the migration failed
    throw e; 
  }

  // --- 6. MIGRATE PENDING UPLOAD QUEUE ---
  // We do this outside the SQLite transaction because it relies on purely in-memory/JSON states
  try {
    const queue = UploadQueueManager.getQueue();
    let queueModified = false;

    for (const itemId of Object.keys(queue)) {
      const entries = queue[itemId];
      let entryModified = false;

      for (const entry of entries) {
        if (entry.encrypted_dek && entry.dek_iv && entry.dek_tag) {
          const dekBuffer = encryptionService.unwrapDEK(entry.encrypted_dek, entry.dek_iv, entry.dek_tag);
          if (dekBuffer) {
            const newWrapped = encryptionService.wrapDEK(dekBuffer);
            if (newWrapped) {
              entry.encrypted_dek = newWrapped.encrypted_dek;
              entry.dek_iv = newWrapped.dek_iv;
              entry.dek_tag = newWrapped.dek_tag;
              entryModified = true;
            }
          }
        }
        // Also re-wrap companion PencilKit drawing strokes DEK so guest drawings stay editable after sync/reinstall.
        if (entry.drawing?.encryptedDek && entry.drawing?.dekIv && entry.drawing?.dekTag) {
          const drawingDek = encryptionService.unwrapDEK(
            entry.drawing.encryptedDek,
            entry.drawing.dekIv,
            entry.drawing.dekTag,
          );
          if (drawingDek) {
            const newDrawingWrapped = encryptionService.wrapDEK(drawingDek);
            if (newDrawingWrapped) {
              entry.drawing = {
                ...entry.drawing,
                encryptedDek: newDrawingWrapped.encrypted_dek,
                dekIv: newDrawingWrapped.dek_iv,
                dekTag: newDrawingWrapped.dek_tag,
              };
              entryModified = true;
            }
          }
        }
      }

      if (entryModified) {
        queueModified = true;
        for (const entry of entries) {
          UploadQueueManager.updateQueueEntry(itemId, entry.tempId, {
            encrypted_dek: entry.encrypted_dek,
            dek_iv: entry.dek_iv,
            dek_tag: entry.dek_tag,
            ...(entry.drawing ? { drawing: entry.drawing } : {}),
          });
        }
      }
    }
    
    if (queueModified) console.log("✅ Upload Queue DEKs Migrated successfully.");
  } catch (e) {
    console.error("❌ Failed to migrate upload queue:", e);
  }

  console.log("✅ Migration Complete. All local data is now encrypted with the Master Key.");
};


// import { encryptionService } from '../middleware/EncryptionMiddleware';
// import { powerSync } from '../database/AppDatabase';
// import { UploadQueueManager } from '../utils/UploadQueueManager';

// export const migrateLocalDataToEncrypted = async () => {
//   console.log("🔒 Starting Migration: Guest Keys -> Master Keys...");

//   // 1. MIGRATE SQLITE DATABASE (ITEMS)
//   const result = await powerSync.getAll('SELECT * FROM items WHERE deleted_at IS NULL');
  
//   if (result.length > 0) {
//     await powerSync.writeTransaction(async (tx) => {
//       for (const row of result) {
//         const isEnc = (txt: string) => txt && txt.includes(':') && txt.split(':').length === 3;

//         const plainContent = isEnc(row.content) ? (encryptionService.decrypt(row.content) || row.content) : (row.content || '');
//         const newEncryptedContent = encryptionService.encrypt(plainContent) || plainContent;

//         const plainNotes = isEnc(row.notes) ? (encryptionService.decrypt(row.notes) || row.notes) : (row.notes || '');
//         const newEncryptedNotes = encryptionService.encrypt(plainNotes) || plainNotes;

//         // 🟢 FIX: Migrate Categories
//         let newEncryptedCategories = row.categories;
//         if (row.categories) {
//            const plainCategories = isEnc(row.categories) ? (encryptionService.decrypt(row.categories) || row.categories) : row.categories;
//            newEncryptedCategories = encryptionService.encrypt(plainCategories) || plainCategories;
//         }

//         let migratedMediaJson = row.media_items;
//         if (row.media_items && row.media_items !== '[]') {
//           try {
//             const mediaArray = JSON.parse(row.media_items);
//             const updatedMediaArray = mediaArray.map((m: any) => {
//               if (m.encryptedDek && m.dekIv && m.dekTag) {
//                 const dekBuffer = encryptionService.unwrapDEK(m.encryptedDek, m.dekIv, m.dekTag);
//                 if (dekBuffer) {
//                   const newWrapped = encryptionService.wrapDEK(dekBuffer);
//                   if (newWrapped) {
//                     return {
//                       ...m,
//                       encryptedDek: newWrapped.encrypted_dek,
//                       dekIv: newWrapped.dek_iv,
//                       dekTag: newWrapped.dek_tag
//                     };
//                   }
//                 }
//               }
//               return m;
//             });
//             migratedMediaJson = JSON.stringify(updatedMediaArray);
//           } catch (e) {
//             console.warn("Failed to migrate media_items for row", row.id);
//           }
//         }

//         await tx.execute(
//           `UPDATE items 
//            SET content = ?, notes = ?, categories = ?, media_items = ?, _metadata = ?
//            WHERE id = ?`,
//           [
//             newEncryptedContent, newEncryptedNotes, newEncryptedCategories, migratedMediaJson,
//             JSON.stringify({ ...JSON.parse(row._metadata || '{}'), content_ts: Date.now() }),
//             row.id 
//           ]
//         ); 
//       }
//     });
//   }

//   // 2. MIGRATE ITEM REPLIES (🟢 FIX: Catch nested text content)
//   try {
//     const repliesResult = await powerSync.getAll('SELECT * FROM item_replies WHERE deleted_at IS NULL');
//     if (repliesResult.length > 0) {
//       await powerSync.writeTransaction(async (tx) => {
//         for (const row of repliesResult) {
//           const isEnc = (txt: string) => txt && txt.includes(':') && txt.split(':').length === 3;
//           const plainContent = isEnc(row.content) ? (encryptionService.decrypt(row.content) || row.content) : (row.content || '');
//           const newEncryptedContent = encryptionService.encrypt(plainContent) || plainContent;

//           await tx.execute(
//             `UPDATE item_replies SET content = ? WHERE id = ?`,
//             [newEncryptedContent, row.id]
//           );
//         }
//       });
//     }
//   } catch (e) {
//     console.error("❌ Failed to migrate replies:", e);
//   }



//   // 3. MIGRATE GOALS (Title, Description, and Milestones only)
//   try {
//     const goalsResult = await powerSync.getAll('SELECT * FROM goals WHERE deleted_at IS NULL');
//     if (goalsResult.length > 0) {
//       console.log(`🔒 Migrating ${goalsResult.length} Goals to Master Key...`);
//       await powerSync.writeTransaction(async (tx) => {
//         for (const row of goalsResult) {
//           const isEnc = (txt: string) => txt && txt.includes(':') && txt.split(':').length === 3;
//           const safeDec = (txt: string) => isEnc(txt) ? (encryptionService.decrypt(txt) || txt) : txt;
//           const safeEnc = (txt: string) => txt ? (encryptionService.encrypt(txt) || txt) : txt;

//           // 1. Decrypt (if guest key was used) and re-encrypt with Master Key
//           const newTitle = safeEnc(safeDec(row.title));
//           const newDesc = safeEnc(safeDec(row.description));

//           // 2. Safely handle nested milestones array
//           let newMilestonesStr = row.milestones;
//           if (row.milestones) {
//             try { 
//                const parsed = JSON.parse(safeDec(row.milestones)); 
//                const updated = parsed.map((m: any) => ({
//                  ...m,
//                  title: safeEnc(safeDec(m.title)) // Encrypt inner milestone titles
//                }));
//                newMilestonesStr = JSON.stringify(updated);
//             } catch(e) {}
//           }

//           await tx.execute(
//             `UPDATE goals SET 
//               title = ?, description = ?, milestones = ?,
//               _metadata = ?
//              WHERE id = ?`,
//             [
//               newTitle, newDesc, newMilestonesStr,
//               JSON.stringify({ ...JSON.parse(row._metadata || '{}'), updated_at_ts: Date.now() }),
//               row.id
//             ]
//           );
//         }
//       });
//     }
//   } catch (e) {
//     console.error("❌ Failed to migrate goals:", e);
//   }


//   // 4. MIGRATE HABITS (Title and Description)
//   try {
//     const habitsResult = await powerSync.getAll('SELECT * FROM habits WHERE deleted_at IS NULL');
//     if (habitsResult.length > 0) {
//       console.log(`🔒 Migrating ${habitsResult.length} Habits to Master Key...`);
//       await powerSync.writeTransaction(async (tx) => {
//         for (const row of habitsResult) {
//           const isEnc = (txt: string) => txt && txt.includes(':') && txt.split(':').length === 3;
//           const safeDec = (txt: string) => isEnc(txt) ? (encryptionService.decrypt(txt) || txt) : txt;
//           const safeEnc = (txt: string) => txt ? (encryptionService.encrypt(txt) || txt) : txt;

//           // Decrypt (if guest key was used) and re-encrypt with Master Key
//           const newTitle = safeEnc(safeDec(row.title));
//           const newDesc = safeEnc(safeDec(row.description));

//           await tx.execute(
//             `UPDATE habits SET 
//               title = ?, description = ?, 
//               _metadata = ?
//              WHERE id = ?`,
//             [
//               newTitle, newDesc, 
//               JSON.stringify({ ...JSON.parse(row._metadata || '{}'), updated_at_ts: Date.now() }),
//               row.id
//             ]
//           );
//         }
//       });
//     }
//   } catch (e) {
//     console.error("❌ Failed to migrate habits:", e);
//   }


//   // 5. MIGRATE COLLECTIONS (Name and Description)
//   try {
//     const collectionsResult = await powerSync.getAll('SELECT * FROM collections WHERE deleted_at IS NULL');
//     if (collectionsResult.length > 0) {
//       console.log(`🔒 Migrating ${collectionsResult.length} Collections to Master Key...`);
//       await powerSync.writeTransaction(async (tx) => {
//         for (const row of collectionsResult) {
//           const isEnc = (txt: string) => txt && txt.includes(':') && txt.split(':').length === 3;
//           const safeDec = (txt: string) => isEnc(txt) ? (encryptionService.decrypt(txt) || txt) : txt;
//           const safeEnc = (txt: string) => txt ? (encryptionService.encrypt(txt) || txt) : txt;

//           // Decrypt (if guest key was used) and re-encrypt with Master Key
//           const newName = safeEnc(safeDec(row.name));
//           const newDesc = safeEnc(safeDec(row.description));

//           await tx.execute(
//             `UPDATE collections SET 
//               name = ?, description = ?, 
//               _metadata = ?
//              WHERE id = ?`,
//             [
//               newName, newDesc, 
//               JSON.stringify({ ...JSON.parse(row._metadata || '{}'), updated_at_ts: Date.now() }),
//               row.id
//             ]
//           ); 
//         }
//       });
//     }
//   } catch (e) {
//     console.error("❌ Failed to migrate collections:", e);
//   }

//   // 6. MIGRATE PENDING UPLOAD QUEUE
//   try {
//     const queue = UploadQueueManager.getQueue();
//     let queueModified = false;

//     for (const itemId of Object.keys(queue)) {
//       const entries = queue[itemId];
//       let entryModified = false;

//       for (const entry of entries) {
//         if (entry.encrypted_dek && entry.dek_iv && entry.dek_tag) {
//           const dekBuffer = encryptionService.unwrapDEK(entry.encrypted_dek, entry.dek_iv, entry.dek_tag);
//           if (dekBuffer) {
//             const newWrapped = encryptionService.wrapDEK(dekBuffer);
//             if (newWrapped) {
//               entry.encrypted_dek = newWrapped.encrypted_dek;
//               entry.dek_iv = newWrapped.dek_iv;
//               entry.dek_tag = newWrapped.dek_tag;
//               entryModified = true;
//             }
//           }
//         }
//       }

//       // Persist the migrated queue items
//       if (entryModified) {
//         queueModified = true;
//         for (const entry of entries) {
//           UploadQueueManager.updateQueueEntry(itemId, entry.tempId, {
//             encrypted_dek: entry.encrypted_dek,
//             dek_iv: entry.dek_iv,
//             dek_tag: entry.dek_tag
//           });
//         }
//       }
//     }
    
//     if (queueModified) console.log("✅ Upload Queue DEKs Migrated successfully.");
//   } catch (e) {
//     console.error("❌ Failed to migrate upload queue:", e);
//   }

//   console.log("✅ Migration Complete. All local data is now encrypted with the Master Key.");
// };