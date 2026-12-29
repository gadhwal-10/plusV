import { nativeImage, type NativeImage } from 'electron';

function drawIconBitmap(size: number): Buffer {
  const buf = Buffer.alloc(size * size * 4, 0);

  const setPixel = (x: number, y: number, r: number, g: number, b: number, a: number): void => {
    if (x < 0 || y < 0 || x >= size || y >= size) {
      return;
    }
    const idx = (y * size + x) * 4;
    buf[idx] = b; // BGRA
    buf[idx + 1] = g;
    buf[idx + 2] = r;
    buf[idx + 3] = a;
  };

  const scale = size / 16;
  const fillRect = (x0: number, y0: number, w: number, h: number): void => {
    const sx = Math.round(x0 * scale);
    const sy = Math.round(y0 * scale);
    const ex = Math.round((x0 + w) * scale);
    const ey = Math.round((y0 + h) * scale);
    for (let y = sy; y < ey; y += 1) {
      for (let x = sx; x < ex; x += 1) {
        setPixel(x, y, 31, 94, 255, 255);
      }
    }
  };

  // Bold "V" mark.
  const steps = 8;
  for (let i = 0; i < steps; i += 1) {
    fillRect(2 + i * 0.65, 4 + i, 2, 1.2);
    fillRect(11 - i * 0.65, 4 + i, 2, 1.2);
  }
  fillRect(7, 12, 2, 1.3);

  // Small "+" badge in the upper-right corner.
  fillRect(12.5, 1.5, 1.3, 4);
  fillRect(11.2, 2.8, 3.9, 1.3);

  return buf;
}

/**
 * Generates a crisp 1x/2x tray/menu-bar icon in memory (no external PNG asset required).
 * Uses macOS template image mode so it automatically adapts to light/dark menu bars.
 */
export function createTrayIcon(): NativeImage {
  const icon = nativeImage.createEmpty();
  icon.addRepresentation({
    scaleFactor: 1,
    width: 16,
    height: 16,
    buffer: drawIconBitmap(16),
  });
  icon.addRepresentation({
    scaleFactor: 2,
    width: 32,
    height: 32,
    buffer: drawIconBitmap(32),
  });
  if (process.platform === 'darwin') {
    icon.setTemplateImage(true);
  }
  return icon;
}
