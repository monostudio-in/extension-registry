import crypto from 'node:crypto';
import fs from 'node:fs';

async function main() {
  const {
    CALLBACK_URL = '',
    WEBHOOK_HMAC_SECRET = '',
    UPLOAD_ID = '',
    NONCE = '',
    FILE_URL = '',
    ICON_COMMIT_SHA = '',
    ICON_HASH = '',
    REGISTRY_REPO = 'monostudio-in/extension-registry',
  } = process.env;

  if (!CALLBACK_URL || !WEBHOOK_HMAC_SECRET) {
    throw new Error('CALLBACK_URL and WEBHOOK_HMAC_SECRET secrets are required.');
  }

  let payload;
  if (fs.existsSync('work/result.json')) {
    payload = JSON.parse(fs.readFileSync('work/result.json', 'utf8'));
  } else {
    payload = { outcome: 'failed', rejectionReason: 'Worker did not produce a result payload.' };
  }

  if (payload.outcome === 'published') {
    payload.fileUrl = FILE_URL;
    if (ICON_HASH && ICON_COMMIT_SHA) {
      payload.iconUrl = `https://cdn.jsdelivr.net/gh/${REGISTRY_REPO}@${ICON_COMMIT_SHA}/icons/by-hash/${ICON_HASH}-128.webp`;
      payload.iconUrlLarge = `https://cdn.jsdelivr.net/gh/${REGISTRY_REPO}@${ICON_COMMIT_SHA}/icons/by-hash/${ICON_HASH}-512.webp`;
    }
  }

  const rawBody = JSON.stringify(payload);
  const timestamp = String(Math.floor(Date.now() / 1000));
  const bodyHash = crypto.createHash('sha256').update(rawBody).digest('hex');
  const signature = crypto
    .createHmac('sha256', WEBHOOK_HMAC_SECRET)
    .update(`${timestamp}.${UPLOAD_ID}.${NONCE}.${bodyHash}`)
    .digest('hex');

  const res = await fetch(CALLBACK_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Mono-Timestamp': timestamp,
      'X-Mono-Upload-Id': UPLOAD_ID,
      'X-Mono-Nonce': NONCE,
      'X-Mono-Signature': signature,
    },
    body: rawBody,
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`Callback failed (HTTP ${res.status}): ${errText.slice(0, 200)}`);
  }
  console.log(`Callback acknowledged (HTTP ${res.status}) for upload ${UPLOAD_ID}.`);
}

main().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
