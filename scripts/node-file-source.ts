/**
 * Node.js ByteSource for the CLI: reads a regular file in bounded chunks
 * without loading the whole file into memory. Used only by the local CLI,
 * never bundled into the web app or the Android shell.
 */

import { open } from 'node:fs/promises';
import { READ_CHUNK, type ByteSource } from '../src/core/source';

export interface NodeFileSource extends ByteSource {
  close(): Promise<void>;
}

/** Opens `filePath` as a chunked ByteSource. Caller must call `close()`. */
export async function openFileSource(filePath: string, name: string): Promise<NodeFileSource> {
  const handle = await open(filePath, 'r');
  let size: number;
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) throw new Error(`not a regular file: ${filePath}`);
    size = stat.size;
  } catch (err) {
    await handle.close();
    throw err;
  }
  return {
    name,
    size,
    async read(offset: number, length: number): Promise<Uint8Array> {
      const start = Math.max(0, Math.min(size, Math.floor(offset)));
      const want = Math.max(0, Math.min(READ_CHUNK, Math.floor(length), size - start));
      if (want === 0) return new Uint8Array(0);
      const buffer = Buffer.alloc(want);
      const { bytesRead } = await handle.read(buffer, 0, want, start);
      return buffer.subarray(0, bytesRead);
    },
    async close(): Promise<void> {
      await handle.close();
    },
  };
}
