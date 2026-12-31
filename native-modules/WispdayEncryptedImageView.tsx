import { Image, requireNativeComponent, StyleSheet, useColorScheme, ViewStyle } from 'react-native';
import { memo, useEffect, useState, useCallback } from 'react';
import { encryptionService } from '../middleware/EncryptionMiddleware';
import { isWdc2 } from '../secure-media/mediaFormat';
import { EncryptedVideoFrame } from '../secure-media/EncryptedVideoFrame';
import { EncryptedPdfThumbnail } from '../secure-media/EncryptedPdf';
import { mediaCacheManager } from '../utils/MediaCacheManager';
import { hasStoredSize, rememberNaturalSize } from '../utils/media/naturalSize';
import { isDrawingMedia, setInkRatio } from '../drawing/inkRatio';

interface NativeEncryptedImageProps {
  encryptedFilePath: string;
  decryptionKeyBase64: string; 
  ivBase64: string;
  tagBase64: string;
  resizeMode?: 'cover' | 'contain';
  /** Drawings: the paper behind them. Black / white ink that would vanish on it is shown the other way round. */
  drawingPaper?: 'light' | 'dark';
  /** Drawings: show the ink with a margin, not the whole empty page (display only). */
  trimToInk?: boolean;
  /** Drawings in search results: words to mark (four numbers each, src/drawing/drawingSearch.ts). */
  highlightRects?: number[];
  /** No fade-in once decoded. */
  instant?: boolean;
  /** Start with the picture another view on screen already shows of this file (native, nothing kept). */
  reuseShown?: boolean;
  /** A small, blurred copy (made natively). */
  softCopy?: boolean;
  style?: ViewStyle;
  onLoad?: (event: any) => void; 
}
 
const NativeEncryptedImageView = requireNativeComponent<NativeEncryptedImageProps>('WispdayEncryptedImageView');

function hexToBase64(hex: string): string {
    const bytes = [];
    for (let i = 0; i < hex.length; i += 2) {
      bytes.push(parseInt(hex.substr(i, 2), 16));
    }
    return btoa(String.fromCharCode(...bytes));
}

const NO_MARKS: number[] = [];
/** Pictures that aren't encrypted (just picked, the welcome entry): React Native's own blur, also part of the picture. */
export const SOFT_RADIUS = 28;

export const EncryptedImage = memo(({ img, style, resizeMode = 'cover', onLoad, trimInk = false, instant = false, reuseShown = false, soft = false }: { img: any, style?: any, resizeMode?: 'cover' | 'contain', onLoad?: () => void; /** Drawings: trimmed to the ink; its shape is remembered (src/drawing/inkRatio.ts). */ trimInk?: boolean; /** No fade-in (the viewer opens with the picture ready). */ instant?: boolean; /** The soft copy beside a tall photo (SoftSides). */ soft?: boolean; /** Opened from a card or tile that shows this picture: there from the first frame, sharper a moment later. Never where the view is captured as an image. */ reuseShown?: boolean }) => {
  const rawUri = img?.thumbnail || img?.uri || null;
  // The app sets the colour scheme (Router), so this is the same light / dark as src/drawing/paper.ts.
  const scheme = useColorScheme();
  const isDrawing = isDrawingMedia(img);
  const trim = trimInk && isDrawing;
  // Older entries: the photo's size isn't stored; its shape is known once it is drawn.
  const learnSize = !isDrawing && !soft && !!img?.id && !hasStoredSize(img);
  const handleLoad = (e: any) => {
    const ratio = trim ? e?.nativeEvent?.inkRatio : undefined;
    if (ratio) setInkRatio(img, ratio);
    if (learnSize) rememberNaturalSize(img?.id, e?.nativeEvent?.width, e?.nativeEvent?.height);
    onLoad?.();
  };
  

  // Not on the phone yet (still downloading): this one is on screen, so it goes first.
  useEffect(() => {
    if (!rawUri && img?.id) mediaCacheManager.prioritize(img.id);
  }, [rawUri, img?.id]);

  const currentKey = useCallback((): string | null => {
    const masterOrGuestKey = encryptionService.getRawKeyBase64();
    if (!masterOrGuestKey) return null;
    if (img?.encryptedDek && img?.dekIv && img?.dekTag) {
      const dekBuffer = encryptionService.unwrapDEK(img.encryptedDek, img.dekIv, img.dekTag);
      return dekBuffer ? dekBuffer.toString('base64') : null;
    }
    return masterOrGuestKey;
  }, [img?.encryptedDek, img?.dekIv, img?.dekTag]);
  // Usually right after the first draw; when the picture is to be there from the first frame, with it.
  const [decryptionKeyBase64, setDecryptionKeyBase64] = useState<string | null>(() => (reuseShown && !isWdc2(img) ? currentKey() : null));
  const resolveKey = useCallback(() => setDecryptionKeyBase64(currentKey()), [currentKey]);

  useEffect(() => {
    // 1. Resolve immediately on mount
    resolveKey();

    // 2. Listen to the central middleware for key changes
    const unsubscribe = encryptionService.onKeyChange(() => {
      resolveKey();
    });

    return () => unsubscribe();
  }, [resolveKey]);

  // WDC2 PDFs: first page, decrypted in RAM only.
  if (isWdc2(img) && img?.type === 'document') {
    return (
      <EncryptedPdfThumbnail
        media={img}
        style={style ?? [StyleSheet.absoluteFill, { borderRadius: 16 }]}
        resizeMode={resizeMode === 'contain' ? 'contain' : 'cover'}
        onLoad={onLoad ? () => onLoad() : undefined}
      />
    );
  }

  // WDC2 (chunked) videos: show the decrypted first frame, kept in RAM only.
  if (isWdc2(img)) {
    return (
      <EncryptedVideoFrame
        media={img}
        style={style ?? [StyleSheet.absoluteFill, { borderRadius: 16 }]}
        resizeMode={resizeMode}
        onLoad={onLoad ? () => onLoad() : undefined}
      />
    );
  }

  // The welcome entry's photos come with the app (src/welcome/welcomeSample.ts): nothing to decrypt.
  if (img?.sample === true && rawUri && !img?.encryptionIv) {
    return <Image source={{ uri: rawUri }} style={style ?? StyleSheet.absoluteFill} resizeMode={resizeMode} fadeDuration={0} blurRadius={soft ? SOFT_RADIUS : undefined} onLoad={() => onLoad?.()} />;
  }

  if (!rawUri || !decryptionKeyBase64 || !img?.encryptionIv || !img?.encryptionTag) {
    return null;
  }   

  const filePath = rawUri.replace('file://', '');
  const ivBase64  = hexToBase64(img.encryptionIv);
  const tagBase64 = hexToBase64(img.encryptionTag);

  return (
    <NativeEncryptedImageView
      style={style ?? [StyleSheet.absoluteFill, { borderRadius: 16 }]} 
      encryptedFilePath={filePath}
      decryptionKeyBase64={decryptionKeyBase64} 
      ivBase64={ivBase64}
      tagBase64={tagBase64}  
      resizeMode={resizeMode}
      {...(instant ? { instant: true } : null)}
      {...(reuseShown ? { reuseShown: true } : null)}
      {...(soft ? { softCopy: true } : null)}
      {...(isDrawing ? { drawingPaper: scheme === 'dark' ? 'dark' as const : 'light' as const, trimToInk: trim, highlightRects: img?.searchMarks ?? NO_MARKS } : null)}
      onLoad={trim || learnSize ? handleLoad : onLoad} 
    />
  );
}); 
 
