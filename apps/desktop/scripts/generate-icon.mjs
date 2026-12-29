// Zero-dependency generator for apps/desktop/build/icon.png (512x512 RGBA PNG).
// electron-builder converts this PNG automatically into macOS .icns and Windows .ico.
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as zlib from 'node:zlib';

const SIZE = 512;
const raw = Buffer.alloc((SIZE * 4 + 1) * SIZE, 0);

function setPixel(x, y, r, g, b, a) {
  if (x < 0 || y < 0 || x >= SIZE || y >= SIZE) {
    return;
  }
  const rowStart = y * (SIZE * 4 + 1) + 1;
  const idx = rowStart + x * 4;
  raw[idx] = r;
  raw[idx + 1] = g;
  raw[idx + 2] = b;
  raw[idx + 3] = a;
}

function insideRoundedRect(x, y, size, radius) {
  const cx = Math.min(Math.max(x, radius), size - 1 - radius);
  const cy = Math.min(Math.max(y, radius), size - 1 - radius);
  const dx = x - cx;
  const dy = y - cy;
  return dx * dx + dy * dy <= radius * radius;
}

// Background rounded square (#1F5EFF -> #163EA8 subtle vertical gradient).
for (let y = 0; y < SIZE; y += 1) {
  raw[y * (SIZE * 4 + 1)] = 0; // filter byte: None
  const t = y / (SIZE - 1);
  const r = Math.round(31 * (1 - t) + 22 * t);
  const g = Math.round(94 * (1 - t) + 62 * t);
  const b = Math.round(255 * (1 - t) + 168 * t);
  for (let x = 0; x < SIZE; x += 1) {
    if (insideRoundedRect(x, y, SIZE, 108)) {
      setPixel(x, y, r, g, b, 255);
    }
  }
}

function fillRect(x0, y0, w, h, r, g, b) {
  for (let y = Math.round(y0); y < Math.round(y0 + h); y += 1) {
    for (let x = Math.round(x0); x < Math.round(x0 + w); x += 1) {
      setPixel(x, y, r, g, b, 255);
    }
  }
}

function fillSegment(x1, y1, x2, y2, thickness) {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const len2 = dx * dx + dy * dy;
  const r2 = (thickness / 2) ** 2;
  const minX = Math.floor(Math.min(x1, x2) - thickness);
  const maxX = Math.ceil(Math.max(x1, x2) + thickness);
  const minY = Math.floor(Math.min(y1, y2) - thickness);
  const maxY = Math.ceil(Math.max(y1, y2) + thickness);
  for (let y = minY; y <= maxY; y += 1) {
    for (let x = minX; x <= maxX; x += 1) {
      const t = Math.max(0, Math.min(1, ((x - x1) * dx + (y - y1) * dy) / len2));
      const px = x1 + t * dx;
      const py = y1 + t * dy;
      const d2 = (x - px) ** 2 + (y - py) ** 2;
      if (d2 <= r2) {
        setPixel(x, y, 255, 255, 255, 255);
      }
    }
  }
}

// White "V"
fillSegment(126, 152, 232, 392, 56);
fillSegment(338, 152, 232, 392, 56);

// White "+"
fillRect(386, 98, 28, 100, 255, 255, 255);
fillRect(350, 134, 100, 28, 255, 255, 255);

const crcTable = new Uint32Array(256);
for (let i = 0; i < 256; i += 1) {
  let c = i;
  for (let j = 0; j < 8; j += 1) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  crcTable[i] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const tag = Buffer.from(type, 'ascii');
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([tag, data])), 0);
  return Buffer.concat([len, tag, data, crc]);
}

const ihdr = Buffer.alloc(13);
ihdr.writeUInt32BE(SIZE, 0);
ihdr.writeUInt32BE(SIZE, 4);
ihdr[8] = 8; // bit depth
ihdr[9] = 6; // RGBA
ihdr[10] = 0; // compression
ihdr[11] = 0; // filter
ihdr[12] = 0; // interlace

const png = Buffer.concat([
  Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
  chunk('IHDR', ihdr),
  chunk('IDAT', zlib.deflateSync(raw)),
  chunk('IEND', Buffer.alloc(0)),
]);

const outPath = path.resolve(process.cwd(), 'build', 'icon.png');
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, png);
console.log(`Generated ${outPath}`);
