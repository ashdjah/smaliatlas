import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { unzipSync, zipSync } from 'fflate';
import { parseDex } from '../src/core/dex';
import { inspectApk } from '../src/core/apk';
import { parseStringPool } from '../src/core/axml';

const demoDex = unzipSync(new Uint8Array(fs.readFileSync('samples/demo.apk')))['classes.dex'];

function patchU32(bytes: Uint8Array, off: number, value: number): void {
  bytes[off] = value & 0xff;
  bytes[off + 1] = (value >>> 8) & 0xff;
  bytes[off + 2] = (value >>> 16) & 0xff;
  bytes[off + 3] = (value >>> 24) & 0xff;
}

function writeU32(bytes: number[], off: number, value: number): void {
  bytes[off] = value & 0xff;
  bytes[off + 1] = (value >>> 8) & 0xff;
  bytes[off + 2] = (value >>> 16) & 0xff;
  bytes[off + 3] = (value >>> 24) & 0xff;
}

function findAscii(bytes: Uint8Array, text: string, from = 0): number {
  const pat = Array.from(text, (c) => c.charCodeAt(0));
  outer: for (let i = from; i + pat.length <= bytes.length; i++) {
    for (let k = 0; k < pat.length; k++) if (bytes[i + k] !== pat[k]) continue outer;
    return i;
  }
  return -1;
}

describe('malformed input limits', () => {
  it('rejects DEX index tables that point outside the file', () => {
    const evil = demoDex.slice(0, 112);
    const dv = new DataView(evil.buffer);
    dv.setUint32(56, 0x7fffffff, true);
    dv.setUint32(60, 112, true);
    expect(() => parseDex(evil)).toThrow(/string_ids table is out of range/);
  });

  it('skips a deflate entry whose declared size exceeds the cap', () => {
    // fflate rejects extreme deflate ratios itself, so give the entry a large
    // compressed size and declare 128 MiB + 1 uncompressed bytes.
    const bomb = zipSync({
      'classes.dex': [new Uint8Array(1024).fill(65), { level: 6 }],
      'pad.bin': [new Uint8Array(131072), { level: 0 }],
    });
    const central = findAscii(bomb, 'PK\x01\x02');
    expect(central).toBeGreaterThanOrEqual(0);
    patchU32(bomb, central + 20, 131072);
    patchU32(bomb, central + 24, 128 * 1024 * 1024 + 1);
    const apk = inspectApk(bomb, 'bomb.apk');
    expect(apk.warnings.some((w) => w.includes('Skipped oversized entry: classes.dex'))).toBe(true);
    expect(apk.dexes.length).toBe(0);
  });

  it('clamps AXML string pools to the bytes that exist', () => {
    const pool = new Array<number>(32).fill(0);
    pool[0] = 0x01;
    pool[1] = 0x00;
    pool[2] = 28;
    pool[3] = 0;
    writeU32(pool, 4, 32);
    writeU32(pool, 8, 1_000_000);
    writeU32(pool, 20, 32);
    expect(parseStringPool(new Uint8Array(pool), 0).length).toBe(1);
  });
});

describe('Android settings storage encryption', () => {
  const mainActivity = fs.readFileSync('android/app/src/main/java/com/smaliatlas/app/MainActivity.kt', 'utf8');
  const manifest = fs.readFileSync('android/app/src/main/AndroidManifest.xml', 'utf8');

  it('encrypts settings.json with an AndroidKeyStore AES-GCM key and keeps plaintext migration', () => {
    expect(mainActivity).toContain('KeyStore.getInstance("AndroidKeyStore")');
    expect(mainActivity).toContain('KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore"');
    expect(mainActivity).toContain('KeyProperties.BLOCK_MODE_GCM');
    expect(mainActivity).toContain('KeyProperties.ENCRYPTION_PADDING_NONE');
    expect(mainActivity).toContain('Cipher.getInstance("AES/GCM/NoPadding")');
    expect(mainActivity).toContain('SETTINGS_ENC_PREFIX = "enc1:"');
    expect(mainActivity).toContain('val stored = encryptSettings(json)');
    expect(mainActivity).toContain('decryptSettings(file.readText(Charsets.UTF_8))');
    expect(mainActivity).toContain('MAX_SETTINGS_FILE_BYTES');
    expect(mainActivity).toContain('GCMParameterSpec(SETTINGS_GCM_TAG_BITS');
    expect(mainActivity).toContain('val key = settingsKey(true) ?: throw IllegalStateException');
    expect(mainActivity).toContain('val key = settingsKey(false) ?: return SettingsReadResult.PermanentFailure');
    expect(mainActivity).toContain('settingsDecryptFailed = true');
    expect(mainActivity).toContain('if (file.length() > MAX_SETTINGS_FILE_BYTES) {');
    expect(mainActivity).toContain('if (json.toByteArray(Charsets.UTF_8).size > MAX_SETTINGS_BYTES) {');
    expect(mainActivity).toContain('settings.json.unreadable-$stamp.bak');
    expect(mainActivity).toContain('while (quarantine.exists())');
    expect(mainActivity).toContain('if (!quarantineSettingsFile(target)) return false');
    expect(mainActivity).toContain('GCMParameterSpec(SETTINGS_GCM_TAG_BITS, payload.copyOfRange(0, SETTINGS_GCM_IV_BYTES))');
    expect(mainActivity).toContain('Log.e(TAG, "Could not read settings", e)');
    expect(mainActivity).toContain('catch (e: AEADBadTagException)');
    expect(mainActivity).toContain('catch (e: KeyPermanentlyInvalidatedException)');
    expect(mainActivity).toContain('SettingsReadResult.PermanentFailure');
    expect(mainActivity).toContain('SettingsReadResult.TransientFailure');
    expect(mainActivity).toContain('settingsWriteBlocked = true');
    expect(mainActivity).toContain('if (settingsWriteBlocked) return false');
    expect(mainActivity).toContain('settingsWriteBlocked = settingsFile().isFile');
    expect(manifest).toContain('android:allowBackup="false"');
  });
});

describe('Android bridge input validation', () => {
  const read = (path: string) => fs.readFileSync(path, 'utf8');
  const engine = read('android/app/src/main/java/com/smaliatlas/app/LocalAiEngine.kt');
  const reader = read('android/app/src/main/java/com/smaliatlas/app/ChunkedFileReader.kt');
  const updates = read('android/app/src/main/java/com/smaliatlas/app/UpdateManager.kt');
  const icons = read('android/app/src/main/java/com/smaliatlas/app/IconSwitcher.kt');
  const activity = read('android/app/src/main/java/com/smaliatlas/app/MainActivity.kt');

  it('requires a persisted SAF read grant and a content:// URI before loading a device model', () => {
    expect(engine).toContain('if (!clean.startsWith("content://") || clean.length > MAX_URI_CHARS) return false');
    expect(engine).toContain('resolver.persistedUriPermissions.any { it.uri == uri && it.isReadPermission }');
    expect(engine).toContain('if (!hasPersistedReadGrant(Uri.parse(clean))) return false');
  });

  it('keeps existing bounds on chunks, update downloads, icon styles, device chat and exports', () => {
    expect(reader).toContain('if (offset < 0 || reqLength <= 0) return ""');
    expect(reader).toContain('val want = min(reqLength, MAX_CHUNK)');
    expect(reader).toContain('const val MAX_CHUNK = 512 * 1024');
    expect(updates).toContain('if (!ALLOWED_DOWNLOAD_URL.matches(url)) return failState');
    expect(updates).toContain('if (!SHA256_HEX.matches(expected)) return failState');
    expect(updates).toContain('if (size <= 0 || size > MAX_APK_BYTES) return failState');
    expect(icons).toContain('val wanted = aliases[style] ?: return false');
    expect(engine).toContain('if (json.length == 0 || json.length > MAX_MESSAGES_JSON_CHARS) return null');
    expect(engine).toContain('if (count !in 1..MAX_MESSAGES) return null');
    expect(engine).toContain('if (content.isEmpty() || content.length > MAX_MESSAGE_CHARS) return null');
    expect(engine).toContain('val maxNew = maxTokens.coerceIn(1, MAX_OUTPUT_TOKENS)');
    expect(engine).toContain('val temp = temperature.coerceIn(0.0, 2.0).toFloat()');
    expect(engine).toContain('val p = topP.coerceIn(0.05, 1.0).toFloat()');
    expect(activity).toContain('if (text.isEmpty() || text.length > MAX_EXPORT_CHARS) return false');
    expect(activity).toContain('if (uri.scheme != "https") return false');
  });
});
