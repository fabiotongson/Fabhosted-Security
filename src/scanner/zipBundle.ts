import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function computeCrc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function toDosTimeDate(mtimeMs: number): { dosTime: number; dosDate: number } {
  const d = new Date(mtimeMs || Date.now());
  const year = Math.max(1980, d.getUTCFullYear());
  const month = d.getUTCMonth() + 1;
  const day = d.getUTCDate();
  const hours = d.getUTCHours();
  const minutes = d.getUTCMinutes();
  const seconds = Math.floor(d.getUTCSeconds() / 2);

  const dosTime = ((hours & 0x1f) << 11) | ((minutes & 0x3f) << 5) | (seconds & 0x1f);
  const dosDate = (((year - 1980) & 0x7f) << 9) | ((month & 0x0f) << 5) | (day & 0x1f);
  return { dosTime, dosDate };
}

interface ZipEntry {
  relPath: string;
  isDir: boolean;
  data: Buffer;
  mode: number;
  mtimeMs: number;
}

export function buildPluginZipBundle(rootDir: string, archiveRootPrefix = 'fabhosted-security'): Buffer {
  const cleanPrefix = archiveRootPrefix.replace(/^\/+|\/+$/g, '') || 'fabhosted-security';
  const root = path.resolve(rootDir);
  if (!fs.existsSync(root)) {
    throw new Error(`Plugin source directory does not exist: ${root}`);
  }

  const entries: ZipEntry[] = [];
  const rootStat = fs.statSync(root);
  entries.push({
    relPath: `${cleanPrefix}/`,
    isDir: true,
    data: Buffer.alloc(0),
    mode: 0o755,
    mtimeMs: rootStat.mtimeMs,
  });

  const walk = (dir: string) => {
    const items = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const item of items) {
      const abs = path.join(dir, item.name);
      const rel = `${cleanPrefix}/${path.relative(root, abs).replace(/\\/g, '/')}`;
      const stat = fs.statSync(abs);

      if (item.isDirectory()) {
        entries.push({
          relPath: rel.endsWith('/') ? rel : `${rel}/`,
          isDir: true,
          data: Buffer.alloc(0),
          mode: 0o755,
          mtimeMs: stat.mtimeMs,
        });
        walk(abs);
      } else if (item.isFile()) {
        entries.push({
          relPath: rel,
          isDir: false,
          data: fs.readFileSync(abs),
          mode: stat.mode & 0o777,
          mtimeMs: stat.mtimeMs,
        });
      }
    }
  };

  walk(root);

  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.relPath, 'utf8');
    const { dosTime, dosDate } = toDosTimeDate(entry.mtimeMs);
    const uncompressedSize = entry.data.length;
    const crc = entry.isDir ? 0 : computeCrc32(entry.data);

    let method = 0;
    let compressedData = entry.data;
    if (!entry.isDir && uncompressedSize > 0) {
      const deflated = zlib.deflateRawSync(entry.data, { level: 9 });
      if (deflated.length < uncompressedSize) {
        method = 8;
        compressedData = deflated;
      }
    }

    // Local file header (30 bytes + filename)
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4); // version needed to extract (2.0)
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename encoding bit
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(dosTime, 10);
    localHeader.writeUInt16LE(dosDate, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressedData.length, 18);
    localHeader.writeUInt32LE(uncompressedSize, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28); // extra field length

    localParts.push(localHeader, nameBuf, compressedData);

    // Central directory header (46 bytes + filename)
    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE((3 << 8) | 20, 4); // UNIX creator + version 2.0
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8); // UTF-8 filename encoding bit
    centralHeader.writeUInt16LE(method, 10);
    centralHeader.writeUInt16LE(dosTime, 12);
    centralHeader.writeUInt16LE(dosDate, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(compressedData.length, 20);
    centralHeader.writeUInt32LE(uncompressedSize, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30); // extra length
    centralHeader.writeUInt16LE(0, 32); // comment length
    centralHeader.writeUInt16LE(0, 34); // disk number start
    centralHeader.writeUInt16LE(0, 36); // internal attrs
    const unixType = entry.isDir ? 0o040000 : 0o100000;
    const externalAttrs = (((unixType | (entry.mode & 0o777)) << 16) | (entry.isDir ? 0x10 : 0x20)) >>> 0;
    centralHeader.writeUInt32LE(externalAttrs, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBuf);

    offset += localHeader.length + nameBuf.length + compressedData.length;
  }

  const centralDirBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDirBuf, eocd]);
}
