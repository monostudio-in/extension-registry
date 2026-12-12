import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import JSZip from 'jszip';
import sharp from 'sharp';

const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;
const MAX_UNCOMPRESSED_BYTES = 200 * 1024 * 1024;
const MAX_ENTRIES = 5000;
const MAX_COMPRESSION_RATIO = 100;
const MAX_ICON_128_BYTES = 20 * 1024;

const FORBIDDEN_EXTENSIONS = new Set(['.exe', '.dll', '.bat', '.cmd', '.msi', '.scr', '.pif', '.com', '.vbs']);
const SECRET_PATTERNS = [
  /ghp_[A-Za-z0-9]{30,}/,
  /github_pat_[A-Za-z0-9_]{40,}/,
  /sk_live_[A-Za-z0-9]{20,}/,
  /sb_secret_[A-Za-z0-9_-]{20,}/,
  /AIza[0-9A-Za-z\-_]{35}/,
  /-----BEGIN (?:RSA|EC|OPENSSH|PRIVATE) KEY-----/,
  /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/,
];

function stripJsonc(raw) {
  let out = '';
  let i = 0;
  const s = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  while (i < s.length) {
    const ch = s[i];
    if (ch === '"') {
      out += ch;
      i++;
      while (i < s.length) {
        const c = s[i];
        out += c;
        if (c === '\\' && i + 1 < s.length) {
          out += s[i + 1];
          i += 2;
          continue;
        }
        i++;
        if (c === '"') break;
      }
      continue;
    }
    if (ch === '/' && s[i + 1] === '/') {
      i += 2;
      while (i < s.length && s[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && s[i + 1] === '*') {
      i += 2;
      while (i < s.length && !(s[i] === '*' && s[i + 1] === '/')) i++;
      i += 2;
      continue;
    }
    out += ch;
    i++;
  }
  return out.replace(/,\s*([}\]])/g, '$1');
}

function parseJsonc(raw) {
  return JSON.parse(stripJsonc(raw));
}

function toDict(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const out = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === 'string') out[k] = v;
    else if (v && typeof v === 'object' && typeof v.message === 'string') out[k] = v.message;
  }
  return out;
}

function humanizeKey(key, fallbackId) {
  if ((key === 'ext.name' || key === 'displayName' || key === 'name') && fallbackId) {
    const tail = fallbackId.includes('.') ? fallbackId.split('.').pop() : fallbackId;
    return tail.replace(/[-_]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()).trim();
  }
  if (key === 'ext.description' || key === 'description') return '';
  const tail = key.includes('.') ? key.split('.').pop() : key;
  return tail
    .replace(/[-_]+/g, ' ')
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .trim();
}

function resolveDefaultLocale(input, defaultDict, fallbackId) {
  if (typeof input !== 'string') return '';
  if (!input.includes('%')) return input;
  return input.replace(/%([^%\s]+)%/g, (_m, k) => defaultDict[k] || humanizeKey(k, fallbackId));
}

function writeOutput(key, value) {
  const outFile = process.env.GITHUB_OUTPUT;
  if (outFile) fs.appendFileSync(outFile, `${key}=${value}\n`);
}

function writeResultAndExit(result, outcome) {
  fs.mkdirSync('work', { recursive: true });
  fs.writeFileSync('work/result.json', JSON.stringify(result, null, 2));
  writeOutput('outcome', outcome);
  if (result.releaseTag) writeOutput('release_tag', result.releaseTag);
  if (result.assetName) writeOutput('asset_name', result.assetName);
  writeOutput('has_icon', result.iconHash ? 'true' : 'false');
  if (result.iconHash) writeOutput('icon_hash', result.iconHash);
  // Keep public GitHub Actions logs brief; detailed reasons live in DB/portal
  console.log(`Package validation finished: outcome=${outcome}`);
  process.exit(0);
}

async function main() {
  const {
    EXT_ID = '',
    PUBLISHER = '',
    VERSION = '',
    INCOMING_URL = '',
    CATEGORY_OVERRIDE = '',
    CHANGELOG_OVERRIDE = '',
  } = process.env;

  const reject = (reason) => writeResultAndExit({ outcome: 'rejected', rejectionReason: reason }, 'rejected');

  if (!INCOMING_URL || !EXT_ID || !VERSION) {
    return writeResultAndExit({ outcome: 'failed', rejectionReason: 'Missing worker inputs.' }, 'failed');
  }

  // 1. Download archive from signed incoming URL
  const res = await fetch(INCOMING_URL);
  if (!res.ok) {
    return writeResultAndExit(
      { outcome: 'failed', rejectionReason: `Failed to fetch incoming archive (HTTP ${res.status}).` },
      'failed',
    );
  }
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length === 0 || buf.length > MAX_UPLOAD_BYTES) {
    return reject(`Archive size (${buf.length} bytes) exceeds 50 MB limit.`);
  }

  fs.mkdirSync('work/icons', { recursive: true });
  fs.writeFileSync('work/package.msxt', buf);

  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');

  // 2. Load zip and validate structure, paths, symlinks, entry count, uncompressed size, compression ratio
  let zip;
  try {
    zip = await JSZip.loadAsync(buf);
  } catch {
    return reject('Invalid archive: file is not a readable .msxt / ZIP package.');
  }

  const entries = Object.entries(zip.files);
  if (entries.length === 0 || entries.length > MAX_ENTRIES) {
    return reject(`Archive entry count (${entries.length}) must be between 1 and ${MAX_ENTRIES}.`);
  }

  let totalUncompressed = 0;
  let manifestEntry = null;
  let stripPrefix = '';

  for (const [rawPath, entry] of entries) {
    const unixMode = (entry.unixPermissions || 0) & 0o170000;
    if (unixMode === 0o120000) {
      return reject(`Symlinks are prohibited inside .msxt archives: ${rawPath}`);
    }
    const normalized = rawPath.replace(/\\/g, '/');
    if (normalized.startsWith('/') || normalized.includes('..') || /^[A-Za-z]:/.test(normalized)) {
      return reject(`Unsafe path detected inside archive: ${rawPath}`);
    }
    if (entry.dir) continue;

    const ext = path.extname(normalized).toLowerCase();
    if (FORBIDDEN_EXTENSIONS.has(ext)) {
      return reject(`Disallowed binary file type (${ext}) detected inside archive.`);
    }

    const fileBuf = await entry.async('nodebuffer');
    totalUncompressed += fileBuf.length;
    if (totalUncompressed > MAX_UNCOMPRESSED_BYTES) {
      return reject('Uncompressed archive size exceeds 200 MB safety limit.');
    }

    // Secret scan on small text/JS/JSON files (<= 2 MB)
    if (fileBuf.length <= 2 * 1024 * 1024 && /\.(js|mjs|cjs|ts|json|jsonc|env|yml|yaml|md)$/i.test(normalized)) {
      const textSample = fileBuf.toString('utf8');
      for (const re of SECRET_PATTERNS) {
        if (re.test(textSample)) {
          return reject(`Potential hardcoded secret detected in ${normalized}. Remove credentials before publishing.`);
        }
      }
    }

    const clean = normalized.replace(/^\/+/, '');
    const parts = clean.split('/');
    if (!manifestEntry && (clean === 'manifest.json' || clean === 'manifest.jsonc')) {
      manifestEntry = entry;
      stripPrefix = '';
    } else if (!manifestEntry && parts.length === 2 && (parts[1] === 'manifest.json' || parts[1] === 'manifest.jsonc')) {
      manifestEntry = entry;
      stripPrefix = `${parts[0]}/`;
    }
  }

  if (buf.length > 0 && totalUncompressed / buf.length > MAX_COMPRESSION_RATIO) {
    return reject('Suspicious archive compression ratio exceeded safety cap.');
  }

  if (!manifestEntry) {
    return reject('Missing manifest.json or manifest.jsonc in .msxt package.');
  }

  let manifest;
  try {
    manifest = parseJsonc(await manifestEntry.async('string'));
  } catch {
    return reject('manifest.json(c) is not valid JSON/JSONC.');
  }

  // 3. Validate manifest.id & manifest.version match requested publish session
  const manifestVer = String(manifest.version || '').trim().replace(/^v/i, '');
  if (manifestVer !== VERSION) {
    return reject(`manifest.version (${manifestVer}) does not match requested publish version (${VERSION}).`);
  }

  const manifestIdClean = String(manifest.id || '').trim().toLowerCase();
  const expectedTail = EXT_ID.startsWith(`${PUBLISHER}.`) ? EXT_ID.slice(PUBLISHER.length + 1) : EXT_ID;
  if (manifestIdClean !== EXT_ID && manifestIdClean !== expectedTail) {
    return reject(`manifest.id (${manifestIdClean}) does not match target extension ID (${EXT_ID}).`);
  }

  // 4. Extract all root-level manifest.nls*.json(c) & package.nls*.json(c) bundles
  const manifestNls = {};
  const nlsPriority = {};
  for (const [rawPath, entry] of entries) {
    if (entry.dir) continue;
    const norm = rawPath.replace(/\\/g, '/').replace(/^\/+/, '');
    const rel = stripPrefix && norm.startsWith(stripPrefix) ? norm.slice(stripPrefix.length) : norm;
    const cleanRel = rel.replace(/^\.\//, '').replace(/^\/+/, '');
    if (/(?:^|\/)(?:node_modules|tests?|__tests__|fixtures)\//i.test(cleanRel)) continue;

    const isRootFile = !cleanRel.includes('/');
    const base = cleanRel.split('/').pop() || cleanRel;
    const lower = base.toLowerCase();

    let localeKey = null;
    if (lower === 'manifest.nls.json' || lower === 'manifest.nls.jsonc' || lower === 'package.nls.json' || lower === 'package.nls.jsonc') {
      localeKey = 'default';
    } else {
      const m = /^(?:manifest|package)\.nls\.([^/]+)\.jsonc?$/i.exec(lower);
      if (m) localeKey = m[1].toLowerCase().replace(/_/g, '-');
    }
    if (!localeKey) continue;

    const isManifestNls = lower.startsWith('manifest.nls');
    const score = (isRootFile ? 10 : 1) + (isManifestNls ? 2 : 0);
    if ((nlsPriority[localeKey] || 0) >= score) continue;

    try {
      const dict = toDict(parseJsonc(await entry.async('string')));
      if (Object.keys(dict).length > 0) {
        manifestNls[localeKey] = dict;
        nlsPriority[localeKey] = score;
      }
    } catch {
      /* ignore malformed locale file */
    }
  }

  const defaultDict = manifestNls.default || manifestNls.en || {};
  const resolvedName = resolveDefaultLocale(String(manifest.name || EXT_ID), defaultDict, EXT_ID).trim().slice(0, 120);
  const resolvedShortDesc = resolveDefaultLocale(String(manifest.description || ''), defaultDict, EXT_ID).trim().slice(0, 200);

  // Helper to read relative text entry
  const readRelText = async (relPath) => {
    if (!relPath || typeof relPath !== 'string') return null;
    const clean = relPath.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
    const full = stripPrefix ? `${stripPrefix}${clean}` : clean;
    const hit = zip.file(full) || zip.file(clean);
    if (!hit || hit.dir) return null;
    return hit.async('string');
  };

  // Inline external contributes.configuration / languages if referenced as file paths
  const contributes = manifest.contributes && typeof manifest.contributes === 'object' ? { ...manifest.contributes } : {};
  if (typeof contributes.configuration === 'string') {
    const rawCfg = await readRelText(contributes.configuration);
    if (rawCfg) {
      try {
        contributes.configuration = parseJsonc(rawCfg);
      } catch { /* ignore */ }
    }
  }
  if (typeof contributes.languages === 'string') {
    const rawLang = await readRelText(contributes.languages);
    if (rawLang) {
      try {
        contributes.languages = parseJsonc(rawLang);
      } catch { /* ignore */ }
    }
  }

  const readme = (await readRelText(manifest.readme || 'README.md')) || (await readRelText('readme.md'));
  const changelog =
    CHANGELOG_OVERRIDE.trim() ||
    (await readRelText(manifest.changelog || 'CHANGELOG.md')) ||
    (await readRelText('changelog.md')) ||
    null;
  const license = (await readRelText(manifest.license || 'LICENSE')) || (await readRelText('LICENSE.txt')) || null;

  // 5. Icon processing: reject SVG, transcode PNG/WebP/JPG -> 128x128 (<=20KB) & 512x512 WebP, dedupe by content hash
  let iconHash = '';
  if (typeof manifest.icon === 'string' && manifest.icon.trim() && !manifest.icon.startsWith('http')) {
    const iconClean = manifest.icon.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
    const iconExt = path.extname(iconClean).toLowerCase();
    if (iconExt === '.svg') {
      return reject('SVG extension icons are rejected for security. Provide a PNG or WebP icon (at least 128x128).');
    }
    if (!['.png', '.webp', '.jpg', '.jpeg'].includes(iconExt)) {
      return reject(`Unsupported icon format "${iconExt}". Use PNG or WebP.`);
    }
    const iconEntry = zip.file(stripPrefix ? `${stripPrefix}${iconClean}` : iconClean) || zip.file(iconClean);
    if (iconEntry && !iconEntry.dir) {
      const iconBuf = await iconEntry.async('nodebuffer');
      if (iconBuf.length > 5 * 1024 * 1024) {
        return reject('Icon file exceeds 5 MB source size cap.');
      }
      try {
        let webp128 = await sharp(iconBuf).resize(128, 128, { fit: 'cover' }).webp({ quality: 82 }).toBuffer();
        if (webp128.length > MAX_ICON_128_BYTES) {
          webp128 = await sharp(iconBuf).resize(128, 128, { fit: 'cover' }).webp({ quality: 62 }).toBuffer();
        }
        const webp512 = await sharp(iconBuf).resize(512, 512, { fit: 'cover' }).webp({ quality: 86 }).toBuffer();

        iconHash = crypto.createHash('sha256').update(webp512).digest('hex').slice(0, 16);
        fs.writeFileSync('work/icons/icon-128.webp', webp128);
        fs.writeFileSync('work/icons/icon-512.webp', webp512);
      } catch {
        return reject('Failed to decode extension icon image. Ensure it is a valid PNG or WebP.');
      }
    }
  }

  const minAppVersion =
    (manifest.engines && typeof manifest.engines.mscode === 'string' && manifest.engines.mscode.replace(/^[>=^~\s]+/, '')) ||
    (typeof manifest.minAppVersion === 'string' && manifest.minAppVersion.trim()) ||
    null;

  const trimmedManifest = {
    id: EXT_ID,
    name: manifest.name,
    description: manifest.description,
    version: VERSION,
    category: CATEGORY_OVERRIDE || manifest.category || 'Other',
    main: manifest.main,
    activates: Array.isArray(manifest.activates) ? manifest.activates : [],
    engines: manifest.engines || undefined,
    permissions: Array.isArray(manifest.permissions) ? manifest.permissions : [],
    contributes,
  };

  writeResultAndExit(
    {
      outcome: 'published',
      extId: EXT_ID,
      version: VERSION,
      releaseTag: `${EXT_ID}@${VERSION}`,
      assetName: `${EXT_ID}-${VERSION}.msxt`,
      sha256,
      sizeBytes: buf.length,
      minAppVersion,
      name: resolvedName || EXT_ID,
      shortDescription: resolvedShortDesc,
      category: CATEGORY_OVERRIDE || manifest.category || 'Other',
      tags: Array.isArray(manifest.tags) ? manifest.tags : [],
      iconHash,
      iconColor: typeof manifest.iconColor === 'string' ? manifest.iconColor : undefined,
      iconLetter: typeof manifest.iconLetter === 'string' ? manifest.iconLetter : undefined,
      manifest: trimmedManifest,
      manifestNls,
      readme,
      changelog,
      license,
    },
    'published',
  );
}

main().catch((err) => {
  writeResultAndExit(
    { outcome: 'failed', rejectionReason: `Internal validation worker error: ${err?.message || 'unknown'}` },
    'failed',
  );
});
