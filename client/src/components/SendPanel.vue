<script setup>
import { ref, computed, nextTick } from 'vue';
import { encryptLinkClip, encryptCodeClip } from '@shared/crypto-core.js';
import QrCodeSvg from './QrCodeSvg.vue';

const emit = defineEmits(['announce']);

const MAX_PLAINTEXT_BYTES = 128 * 1024;
const encoder = new TextEncoder();

const clipText = ref('');
const accessMode = ref('code');
const ttlSeconds = ref(900);
const viewPolicy = ref('burn');
const passphrase = ref('');
const showPassphrase = ref(false);
const isSubmitting = ref(false);
const errorSummary = ref('');
const textFieldError = ref('');
const errorSummaryEl = ref(null);
const clipTextareaEl = ref(null);

const createdClip = ref(null);
const copyCodeLabel = ref('Copy Code');
const copyLinkLabel = ref('Copy Link');
const isDestroying = ref(false);
const destroyFeedback = ref('');

const byteLength = computed(() => encoder.encode(clipText.value).length);
const formattedSize = computed(() => {
  const b = byteLength.value;
  return b < 1024 ? `${b} B / 128 KB` : `${(b / 1024).toFixed(1)} KB / 128 KB`;
});
const isOversized = computed(() => byteLength.value > MAX_PLAINTEXT_BYTES);

function formatExpiry(expiresAt) {
  const remainingSec = Math.max(0, Math.round((expiresAt - Date.now()) / 1000));
  if (remainingSec < 60) return `Expires in ${remainingSec}s`;
  const mins = Math.round(remainingSec / 60);
  if (mins < 60) return `Expires in ${mins} min`;
  const hrs = Math.round(mins / 60);
  if (hrs < 48) return `Expires in ${hrs} hr`;
  return `Expires in ${Math.round(hrs / 24)} days`;
}

async function copyText(text, labelRef, defaultLabel) {
  let copied = false;
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
    } catch {
      copied = false;
    }
  }
  if (!copied) {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      copied = document.execCommand('copy');
      ta.remove();
    } catch {
      copied = false;
    }
  }
  if (copied) {
    labelRef.value = 'Copied!';
    emit('announce', 'Copied to clipboard');
    window.setTimeout(() => {
      labelRef.value = defaultLabel;
    }, 1800);
  } else {
    labelRef.value = 'Select & Copy';
    emit('announce', 'Clipboard permission blocked; select text and press Ctrl+C');
    window.setTimeout(() => {
      labelRef.value = defaultLabel;
    }, 2200);
  }
}

async function pasteFromClipboard() {
  errorSummary.value = '';
  try {
    const text = await navigator.clipboard.readText();
    clipText.value = text;
    textFieldError.value = isOversized.value ? 'Text exceeds the 128 KB limit.' : '';
    clipTextareaEl.value?.focus();
    emit('announce', 'Pasted text from clipboard.');
  } catch {
    errorSummary.value = 'Browser blocked automatic clipboard read. Press Ctrl+V / Cmd+V in the text box.';
    await nextTick();
    errorSummaryEl.value?.focus();
  }
}

function clearInput() {
  clipText.value = '';
  errorSummary.value = '';
  textFieldError.value = '';
  clipTextareaEl.value?.focus();
}

async function handleSubmit() {
  errorSummary.value = '';
  textFieldError.value = '';

  if (!clipText.value) {
    textFieldError.value = 'Enter or paste text to encrypt.';
    errorSummary.value = 'Please enter text before creating a clip.';
    await nextTick();
    errorSummaryEl.value?.focus();
    return;
  }

  if (isOversized.value) {
    textFieldError.value = 'Text exceeds the 128 KB limit.';
    errorSummary.value = 'Clip text exceeds the 128 KB maximum size.';
    await nextTick();
    errorSummaryEl.value?.focus();
    return;
  }

  const burnAfterRead = viewPolicy.value === 'burn';
  const maxViews = burnAfterRead ? 1 : viewPolicy.value === 'unlimited' ? null : Number(viewPolicy.value);
  isSubmitting.value = true;

  try {
    let serverData = null;
    let shortCode = null;
    let fragmentKey = null;

    for (let attempt = 0; attempt < 2; attempt++) {
      let encrypted;
      if (accessMode.value === 'code') {
        encrypted = await encryptCodeClip(clipText.value, passphrase.value);
        shortCode = encrypted.shortCode;
      } else {
        encrypted = await encryptLinkClip(clipText.value, passphrase.value);
        fragmentKey = encrypted.fragmentKey;
      }

      const res = await fetch('/api/clips', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...encrypted.payload,
          ttlSeconds: Number(ttlSeconds.value),
          burnAfterRead,
          maxViews,
        }),
      });

      if (res.status === 409 && accessMode.value === 'code' && attempt === 0) {
        continue;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || `Server rejected clip (${res.status})`);
      }
      serverData = data;
      break;
    }

    const viewsText = burnAfterRead
      ? 'Burn after 1 read'
      : maxViews
        ? `Up to ${maxViews} reads`
        : 'Unlimited reads';

    const shareUrl =
      accessMode.value === 'link'
        ? `${window.location.origin}/c/${serverData.id}#${fragmentKey}`
        : `${window.location.origin}/?mode=receive`;

    createdClip.value = {
      id: serverData.id,
      deleteToken: serverData.deleteToken,
      accessMode: accessMode.value,
      shortCode,
      shareUrl,
      hasPassphrase: Boolean(passphrase.value),
      metaLine: `${viewsText} · ${formatExpiry(serverData.expiresAt)}`,
      qrValue: shareUrl,
      qrCaption: accessMode.value === 'code' ? 'Scan to open Retrieve page' : 'Scan to open encrypted link',
      destroyed: false,
    };

    // Wipe compose plaintext & passphrase from memory
    clipText.value = '';
    passphrase.value = '';
    destroyFeedback.value = '';
    emit(
      'announce',
      accessMode.value === 'code'
        ? `Clip encrypted. Retrieval code is ${shortCode}`
        : 'Clip encrypted and share link generated.',
    );
  } catch (err) {
    errorSummary.value = err?.message || 'Failed to encrypt and upload clip.';
    await nextTick();
    errorSummaryEl.value?.focus();
  } finally {
    isSubmitting.value = false;
  }
}

async function destroyNow() {
  if (!createdClip.value || createdClip.value.destroyed) return;
  isDestroying.value = true;
  try {
    const res = await fetch(`/api/clips/${encodeURIComponent(createdClip.value.id)}`, {
      method: 'DELETE',
      headers: { 'X-Delete-Token': createdClip.value.deleteToken },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || 'Clip was already deleted or expired.');
    }
    createdClip.value.destroyed = true;
    destroyFeedback.value = 'Clip permanently erased from the server.';
    emit('announce', 'Clip destroyed on server.');
  } catch (err) {
    destroyFeedback.value = err?.message || 'Failed to destroy clip.';
  } finally {
    isDestroying.value = false;
  }
}

async function resetForm() {
  createdClip.value = null;
  errorSummary.value = '';
  textFieldError.value = '';
  destroyFeedback.value = '';
  await nextTick();
  clipTextareaEl.value?.focus();
}

defineExpose({ resetForm });
</script>

<template>
  <section id="panel-send" class="card-panel" role="tabpanel" aria-labelledby="tab-send">
    <form v-if="!createdClip" novalidate @submit.prevent="handleSubmit">
      <div
        v-if="errorSummary"
        ref="errorSummaryEl"
        class="alert-banner alert-danger"
        role="alert"
        tabindex="-1"
      >
        <p>{{ errorSummary }}</p>
      </div>

      <div class="field-group">
        <div class="field-header">
          <label for="clip-text" class="field-label">Clipboard Text</label>
          <div class="field-actions">
            <span class="mono-meta" aria-live="polite">{{ formattedSize }}</span>
            <button type="button" class="btn btn-ghost btn-sm" @click="pasteFromClipboard">
              <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <rect x="8" y="2" width="8" height="4" rx="1"></rect>
                <path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"></path>
              </svg>
              <span>Paste</span>
            </button>
            <button type="button" class="btn btn-ghost btn-sm" @click="clearInput">Clear</button>
          </div>
        </div>
        <textarea
          id="clip-text"
          ref="clipTextareaEl"
          v-model="clipText"
          class="code-textarea"
          rows="9"
          placeholder="Paste text, commands, URLs, or snippets to send to another PC..."
          :aria-invalid="Boolean(textFieldError || isOversized)"
          aria-describedby="clip-text-error"
          required
        ></textarea>
        <p v-if="textFieldError || isOversized" id="clip-text-error" class="field-error" role="alert">
          {{ textFieldError || 'Text exceeds the 128 KB limit. Please shorten it before encrypting.' }}
        </p>
      </div>

      <fieldset class="fieldset-clean">
        <legend class="field-label">Transfer Method</legend>
        <div class="radio-grid">
          <label class="radio-card" :class="{ 'is-selected': accessMode === 'code' }" for="mode-code">
            <input id="mode-code" v-model="accessMode" type="radio" value="code">
            <span class="radio-card-body">
              <span class="radio-card-title">Quick PC-to-PC Code</span>
              <span class="radio-card-desc">Generates an unambiguous 8-character code (<code>XXXX-YYYY</code>) to type on the other PC.</span>
            </span>
          </label>
          <label class="radio-card" :class="{ 'is-selected': accessMode === 'link' }" for="mode-link">
            <input id="mode-link" v-model="accessMode" type="radio" value="link">
            <span class="radio-card-body">
              <span class="radio-card-title">Encrypted Link + QR</span>
              <span class="radio-card-desc">256-bit key stays in URL <code>#fragment</code> (never sent to server) with offline QR code.</span>
            </span>
          </label>
        </div>
      </fieldset>

      <div class="controls-grid">
        <div class="field-group">
          <label for="ttl-select" class="field-label">Auto-Expire After</label>
          <select id="ttl-select" v-model.number="ttlSeconds" class="input-control">
            <option :value="300">5 minutes</option>
            <option :value="900">15 minutes</option>
            <option :value="3600">1 hour</option>
            <option :value="86400">24 hours</option>
            <option :value="604800">7 days</option>
          </select>
        </div>

        <div class="field-group">
          <label for="views-select" class="field-label">Read Limit</label>
          <select id="views-select" v-model="viewPolicy" class="input-control">
            <option value="burn">Burn after 1 read (safest)</option>
            <option value="5">Up to 5 reads</option>
            <option value="10">Up to 10 reads</option>
            <option value="unlimited">Unlimited until expiry</option>
          </select>
        </div>

        <div class="field-group field-passphrase">
          <label for="send-passphrase" class="field-label">Optional Passphrase</label>
          <div class="input-with-btn">
            <input
              id="send-passphrase"
              v-model="passphrase"
              :type="showPassphrase ? 'text' : 'password'"
              class="input-control"
              autocomplete="new-password"
              placeholder="Recommended for passwords or API keys"
              aria-describedby="send-passphrase-help"
            >
            <button
              type="button"
              class="btn btn-icon"
              :aria-label="showPassphrase ? 'Hide passphrase' : 'Show passphrase'"
              :aria-pressed="showPassphrase"
              @click="showPassphrase = !showPassphrase"
            >
              <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"></path>
                <circle cx="12" cy="12" r="3"></circle>
              </svg>
            </button>
          </div>
          <p id="send-passphrase-help" class="field-help">Derived locally with PBKDF2-SHA256 (310,000 iterations).</p>
        </div>
      </div>

      <div class="submit-row">
        <button type="submit" class="btn btn-primary btn-lg" :disabled="isSubmitting">
          <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
            <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
          </svg>
          <span>{{ isSubmitting ? 'Encrypting locally...' : 'Encrypt & Create Clip' }}</span>
        </button>
      </div>
    </form>

    <div v-else class="result-panel" aria-live="polite">
      <div class="result-header">
        <div class="status-badge status-success">
          <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <polyline points="20 6 9 17 4 12"></polyline>
          </svg>
          <span>Encrypted &amp; Ready on PC 2</span>
        </div>
        <span class="mono-meta">{{ createdClip.metaLine }}</span>
      </div>

      <div class="result-grid">
        <div class="result-main">
          <div v-if="createdClip.accessMode === 'code'" class="secret-display">
            <span class="secret-label">Enter this code on the other PC</span>
            <div class="secret-code-row">
              <output class="short-code-output">{{ createdClip.shortCode }}</output>
              <button
                type="button"
                class="btn btn-primary"
                @click="copyText(createdClip.shortCode, copyCodeLabel, 'Copy Code')"
              >
                {{ copyCodeLabel }}
              </button>
            </div>
            <p class="field-help">Open ClipVault on the second PC, click <strong>Retrieve by Code</strong>, and type the 8 characters above.</p>
          </div>

          <div v-else class="secret-display">
            <span class="secret-label">Zero-Knowledge Share Link</span>
            <div class="link-row">
              <output class="share-url-output">{{ createdClip.shareUrl }}</output>
              <button
                type="button"
                class="btn btn-primary"
                @click="copyText(createdClip.shareUrl, copyLinkLabel, 'Copy Link')"
              >
                {{ copyLinkLabel }}
              </button>
            </div>
            <p class="field-help">The key after <code>#</code> stays in your browser and is never sent to the server. Safe to paste in chat apps without bot prefetch burning it.</p>
          </div>

          <div v-if="createdClip.hasPassphrase" class="alert-banner alert-info">
            <strong>Passphrase enabled:</strong> Share the passphrase over a separate channel; recipients need it to decrypt.
          </div>

          <div class="result-actions">
            <button
              type="button"
              class="btn btn-danger"
              :disabled="isDestroying || createdClip.destroyed"
              @click="destroyNow"
            >
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <polyline points="3 6 5 6 21 6"></polyline>
                <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"></path>
                <path d="M10 11v6"></path>
                <path d="M14 11v6"></path>
              </svg>
              <span>{{ createdClip.destroyed ? 'Destroyed' : 'Destroy Clip Now' }}</span>
            </button>
            <button type="button" class="btn btn-secondary" @click="resetForm">Create Another Clip</button>
          </div>
          <p v-if="destroyFeedback" class="field-help" role="status">{{ destroyFeedback }}</p>
        </div>

        <QrCodeSvg :value="createdClip.qrValue" :caption="createdClip.qrCaption" />
      </div>
    </div>
  </section>
</template>
