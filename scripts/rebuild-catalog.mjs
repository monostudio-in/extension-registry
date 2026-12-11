#!/usr/bin/env node
/**
 * Disaster-Recovery Catalog Rebuild Script
 * Reconstructs `extensions` and `extension_versions` directly from public GitHub Releases
 * in `monostudio-in/extension-registry` (never needs legacy DB dump for packages!).
 *
 * Usage:
 *   SUPABASE_URL=... SUPABASE_SECRET_KEY=sb_secret_... DEFAULT_OWNER_USER_ID=<uuid> \
 *   REGISTRY_REPO=monostudio-in/extension-registry node scripts/rebuild-catalog.mjs
 */
import crypto from 'node:crypto';
import JSZip from 'jszip';
import { createClient } from '@supabase/supabase-js';

const {
  SUPABASE_URL,
  SUPABASE_SECRET_KEY,
  SUPABASE_SERVICE_ROLE_KEY,
  DEFAULT_OWNER_USER_ID,
  REGISTRY_REPO = 'monostudio-in/extension-registry',
  GITHUB_TOKEN,
} = process.env;

const SECRET_KEY = SUPABASE_SECRET_KEY || SUPABASE_SERVICE_ROLE_KEY;

if (!SUPABASE_URL || !SECRET_KEY || !DEFAULT_OWNER_USER_ID) {
  console.error('Required env vars: SUPABASE_URL, SUPABASE_SECRET_KEY, DEFAULT_OWNER_USER_ID');
  process.exit(1);
}

const sb = createClient(SUPABASE_URL, SECRET_KEY, {
  auth: { persistSession: false, autoRefreshToken: false },
});

async function fetchReleases() {
  const headers = { Accept: 'application/vnd.github+json', 'User-Agent': 'MonoStudio-Catalog-Rebuild/2.0' };
  if (GITHUB_TOKEN) headers.Authorization = `Bearer ${GITHUB_TOKEN}`;
  const res = await fetch(`https://api.github.com/repos/${REGISTRY_REPO}/releases?per_page=100`, { headers });
  if (!res.ok) throw new Error(`GitHub API error: HTTP ${res.status}`);
  return res.json();
}

async function run() {
  const releases = await fetchReleases();
  console.log(`Found ${releases.length} release(s) in ${REGISTRY_REPO}`);

  for (const rel of releases) {
    const tag = String(rel.tag_name || '');
    const atIdx = tag.lastIndexOf('@');
    if (atIdx <= 0) continue;

    const extId = tag.slice(0, atIdx).toLowerCase();
    const version = tag.slice(atIdx + 1);
    const publisher = extId.split('.')[0];
    const asset = (rel.assets || []).find((a) => String(a.name || '').endsWith('.msxt'));
    if (!asset?.browser_download_url) continue;

    const dl = await fetch(asset.browser_download_url);
    if (!dl.ok) continue;
    const buf = Buffer.from(await dl.arrayBuffer());
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');

    const zip = await JSZip.loadAsync(buf);
    const manifestEntry = zip.file('manifest.json') || zip.file('manifest.jsonc');
    if (!manifestEntry) continue;
    const manifest = JSON.parse(await manifestEntry.async('string'));

    await sb.from('publishers').upsert(
      { user_id: DEFAULT_OWNER_USER_ID, publisher_id: publisher, display_name: publisher },
      { onConflict: 'publisher_id' },
    );

    const isYanked = Boolean(rel.prerelease);
    await sb.from('extensions').upsert(
      {
        id: extId,
        publisher,
        owner_id: DEFAULT_OWNER_USER_ID,
        name: String(manifest.name || extId).slice(0, 120),
        short_description: String(manifest.description || '').slice(0, 200),
        category: manifest.category || 'Other',
        tags: Array.isArray(manifest.tags) ? manifest.tags : [],
        latest_version: isYanked ? null : version,
        status: isYanked ? 'hidden' : 'active',
      },
      { onConflict: 'id' },
    );

    await sb.from('extension_versions').upsert(
      {
        ext_id: extId,
        version,
        status: isYanked ? 'yanked' : 'published',
        registry_repo: REGISTRY_REPO,
        release_tag: tag,
        file_url: asset.browser_download_url,
        sha256,
        size_bytes: buf.length,
        manifest,
        published_at: rel.published_at || new Date().toISOString(),
      },
      { onConflict: 'ext_id,version' },
    );

    console.log(`Rebuilt ${extId}@${version} (${isYanked ? 'yanked' : 'published'}) sha256=${sha256.slice(0, 12)}...`);
  }
}

run().catch((err) => {
  console.error('Catalog rebuild failed:', err);
  process.exit(1);
});
