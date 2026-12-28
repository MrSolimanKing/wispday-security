import QuickCrypto from 'react-native-quick-crypto';
import { Buffer } from 'buffer';
import fs, { Paths } from 'react-native-nitro-file-system';
import { encryptionService } from '../middleware/EncryptionMiddleware';
import { encryptFileNative, prepareAudioNative } from '../../modules/wispday-secure-media';

export type EncryptedAudioFile = {
  path: string;
  plainSize: number;
  durationMs: number;
  encrypted_dek: string;
  dek_iv: string;
  dek_tag: string;
};

/**
 * Audio file → WDC2 at destinationPath (same container and key envelope as videos and PDFs).
 *  1. Native: checked and made an .m4a plaintext temp (copied, or converted from mp3/wav/…).
 *  2. A fresh DEK, wrapped by the master/guest key; the temp is streamed into WDC2 natively
 *     (never through JS memory) and deleted. The source file is left alone.
 * Errors keep their code: AUDIO_TOO_LARGE, AUDIO_UNSUPPORTED, AUDIO_CONVERSION_FAILED, DEK_WRAP_FAILED.
 */
export async function encryptAudioFile(sourceUri: string, destinationPath: string): Promise<EncryptedAudioFile> {
  await encryptionService.waitForWriteKey(); // an account's file waits for the account's key
  if (!encryptionService.getRawKeyBase64()) {
    await encryptionService.getOrGenerateDeviceKey();
  }

  const tmp = `${String(Paths.cache).replace(/^file:\/\//, '')}/wd-audio/${Date.now()}_${Math.random().toString(36).slice(2, 9)}.m4a`;
  try {
    const prepared = await prepareAudioNative(sourceUri, tmp);

    const dek = QuickCrypto.randomBytes(16);
    const wrapped = encryptionService.wrapDEK(dek as any);
    if (!wrapped) {
      dek.fill(0);
      throw new Error('[DEK_WRAP_FAILED] No key available to protect the audio file.');
    }
    const keyBase64 = Buffer.from(dek).toString('base64');
    dek.fill(0);

    const result = await encryptFileNative({
      sourcePath: prepared.path,
      destinationPath: destinationPath.replace(/^file:\/\//, ''),
      keyBase64,
      deleteSource: true,
      contentKind: 'binary',
    });
    return {
      path: result.path,
      plainSize: result.plainSize,
      durationMs: prepared.durationMs,
      encrypted_dek: wrapped.encrypted_dek,
      dek_iv: wrapped.dek_iv,
      dek_tag: wrapped.dek_tag,
    };
  } finally {
    // Never leave the plaintext .m4a behind (already gone after a successful encryption).
    await fs.promises.unlink(tmp).catch(() => {});
  }
}
