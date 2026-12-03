import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

function writeOctal(buf: Buffer, offset: number, length: number, value: number): void {
  const str = value.toString(8).padStart(length - 1, '0') + '\0';
  buf.write(str.slice(-length), offset, length, 'ascii');
}

function createTarHeader(relPath: string, size: number, mode: number, mtime: number): Buffer {
  const header = Buffer.alloc(512, 0);
  const nameBytes = Buffer.from(relPath, 'utf8');
  if (nameBytes.length <= 100) {
    nameBytes.copy(header, 0);
  } else {
    nameBytes.subarray(0, 100).copy(header, 0);
  }

  writeOctal(header, 100, 8, mode & 0o777);
  writeOctal(header, 108, 8, 0);
  writeOctal(header, 116, 8, 0);
  writeOctal(header, 124, 12, size);
  writeOctal(header, 136, 12, Math.floor(mtime / 1000));

  // Checksum placeholder spaces
  header.fill(0x20, 148, 156);
  // Type flag '0' (regular file)
  header.write('0', 156, 1, 'ascii');
  // USTAR magic + version
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');

  let sum = 0;
  for (let i = 0; i < 512; i++) {
    sum += header[i];
  }
  const chk = sum.toString(8).padStart(6, '0') + '\0 ';
  header.write(chk, 148, 8, 'ascii');
  return header;
}

export function buildPhpTarGzBundle(phpRootDir: string): Buffer {
  const blocks: Buffer[] = [];
  const root = path.resolve(phpRootDir);

  const walk = (dir: string) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(abs);
      } else if (entry.isFile()) {
        const rel = 'php-scanner/' + path.relative(root, abs).replace(/\\/g, '/');
        const stat = fs.statSync(abs);
        const content = fs.readFileSync(abs);
        blocks.push(createTarHeader(rel, content.length, stat.mode, stat.mtimeMs));
        blocks.push(content);
        const remainder = content.length % 512;
        if (remainder !== 0) {
          blocks.push(Buffer.alloc(512 - remainder, 0));
        }
      }
    }
  };

  walk(root);
  blocks.push(Buffer.alloc(1024, 0));
  return zlib.gzipSync(Buffer.concat(blocks));
}
