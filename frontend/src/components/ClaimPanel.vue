<script setup>
import { ref, computed, watch, nextTick } from 'vue';
import { decryptLinkClip, decryptCodeClip } from '@shared/crypto-core.js';

const props = defineProps({
  context: {
    type: Object,
    default: null,
  },
  initialError: {
    type: String,
    default: '',
  },
});

const emit = defineEmits(['cancel', 'wipe', 'announce']);

const encoder = new TextEncoder();

const passphrase = ref('');
const showPassphrase = ref(false);
const passphraseError = ref('');
const errorBanner = ref('');
const errorBannerEl = ref(null);
const isDecrypting = ref(false);
const hasDecrypted = ref(false);
const claimedPayload = ref(null);
const decryptedText = ref('');
const decryptedBurned = ref(false);
const decryptedRemaining = ref(null);
const copyLabel = ref('Copy to Clipboard');
let requestGen = 0;

const needsManualPrompt = computed(() => {
  const ctx = props.context;
  if (!ctx) return false;
  return Boolean(ctx.meta.hasPassphrase || (ctx.mode === 'link' && ctx.meta.burnAfterRead));
});

const titleText = computed(() => {
  if (!props.context) return 'Encrypted Clip';
  if (props.context.meta.hasPassphrase) return 'Passphrase Required';
  return props.context.mode === 'code' ? `Clip ${props.context.shortCode}` : 'One-Time Clip';
});

const metaBadge = computed(() => {
  const meta = props.context?.meta;
  if (!meta) return '';
  const viewsSummary = meta.burnAfterRead
    ? '1 read only (burn-after-read)'
    : meta.remainingViews !== null
      ? `${meta.remainingViews} read${meta.remainingViews === 1 ? '' : 's'} remaining`
      : 'Unlimited reads';
  const remainingSec = Math.max(0, Math.round((meta.expiresAt - Date.now()) / 1000));
  const expText =
    remainingSec < 60
      ? `Expires in ${remainingSec}s`
      : remainingSec < 3600
        ? `Expires in ${Math.round(remainingSec / 60)} min`
        : `Expires in ${Math.round(remainingSec / 3600)} hr`;
  return `${viewsSummary} · ${expText}`;
});

const decryptedMeta = computed(() => {
  const bytes = encoder.encode(decryptedText.value).length;
  const formatted = bytes < 1024 ? `${bytes} B` : `${(bytes / 1024).toFixed(1)} KB`;
  return `${formatted} · ${decryptedText.value.length} chars`;
});

const decryptedStatusText = computed(() => {
  if (decryptedBurned.value) return 'Decrypted & Erased from Server';
  if (decryptedRemaining.value !== null) {
    return `Decrypted Locally (${decryptedRemaining.value} reads left)`;
  }
  return 'Decrypted Locally';
});

async function handleRevealAndDecrypt() {
  errorBanner.value = '';
  passphraseError.value = '';
  const ctx = props.context;
  if (!ctx || isDecrypting.value) return;

  if (ctx.meta.hasPassphrase && !passphrase.value) {
    passphraseError.value = 'Enter the passphrase to decrypt this clip.';
    return;
  }

  const gen = ++requestGen;
  isDecrypting.value = true;
  try {
    let payload = claimedPayload.value;
    if (!payload) {
      let res;
      if (ctx.mode === 'code') {
        res = await fetch('/api/codes/claim', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Clipboard-Claim': '1',
          },
          body: JSON.stringify({ lookupHash: ctx.lookupHash }),
        });
      } else {
        res = await fetch(`/api/clips/${encodeURIComponent(ctx.id)}/claim`, {
          method: 'POST',
          headers: { 'X-Clipboard-Claim': '1' },
        });
      }
      const data = await res.json().catch(() => ({}));
      if (gen !== requestGen) return;
      if (!res.ok) {
        throw new Error(data.error || 'Clip is no longer available.');
      }
      payload = data;
      claimedPayload.value = payload;
    }

    const plaintext =
      ctx.mode === 'code'
        ? await decryptCodeClip(payload, ctx.shortCode, passphrase.value)
        : await decryptLinkClip(payload, ctx.fragmentKey, passphrase.value);

    if (gen !== requestGen) return;

    // Strip URL #fragment key from address bar once decrypted
    if (window.location.hash) {
      window.history.replaceState(null, '', window.location.pathname);
    }

    decryptedText.value = plaintext;
    hasDecrypted.value = true;
    decryptedBurned.value = Boolean(payload.burned);
    decryptedRemaining.value = payload.remainingViews ?? null;
    claimedPayload.value = null;
    passphrase.value = '';
    emit('announce', 'Clip decrypted locally.');
  } catch (err) {
    if (gen !== requestGen) return;
    const isAuthFail = err?.name === 'OperationError';
    errorBanner.value = isAuthFail
      ? ctx.meta.hasPassphrase
        ? 'Incorrect passphrase or corrupted key. Try again below.'
        : 'Decryption failed — invalid decryption key or tampered data.'
      : err?.message || 'Failed to retrieve or decrypt clip.';
    await nextTick();
    errorBannerEl.value?.focus();
  } finally {
    if (gen === requestGen) {
      isDecrypting.value = false;
    }
  }
}

watch(
  () => [props.context, props.initialError],
  ([ctx, initErr]) => {
    requestGen += 1;
    passphrase.value = '';
    passphraseError.value = '';
    errorBanner.value = initErr || '';
    claimedPayload.value = null;
    decryptedText.value = '';
    hasDecrypted.value = false;
    decryptedBurned.value = false;
    decryptedRemaining.value = null;
    isDecrypting.value = false;

    if (ctx && !initErr && !needsManualPrompt.value) {
      handleRevealAndDecrypt();
    }
  },
  { immediate: true },
);

async function copyDecrypted() {
  let copied = false;
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(decryptedText.value);
      copied = true;
    } catch {
      copied = false;
    }
  }
  if (!copied) {
    try {
      const ta = document.createElement('textarea');
      ta.value = decryptedText.value;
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
  copyLabel.value = copied ? 'Copied!' : 'Select & Copy';
  emit('announce', copied ? 'Copied to clipboard' : 'Clipboard permission denied; copy manually');
  window.setTimeout(() => {
    copyLabel.value = 'Copy to Clipboard';
  }, 1800);
}

function downloadTxt() {
  const blob = new Blob([decryptedText.value], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'clipboard-snippet.txt';
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function wipeScreen() {
  decryptedText.value = '';
  claimedPayload.value = null;
  passphrase.value = '';
  emit('wipe');
}
</script>

<template>
  <section id="panel-claim" class="card-panel" aria-label="Decrypt clip">
    <div
      v-if="errorBanner"
      ref="errorBannerEl"
      class="alert-banner alert-danger"
      role="alert"
      tabindex="-1"
    >
      <p>{{ errorBanner }}</p>
    </div>

    <div v-if="context && !hasDecrypted && isDecrypting && !needsManualPrompt" class="result-panel" aria-live="polite">
      <div class="result-header">
        <h2 class="panel-heading">Decrypting...</h2>
        <span class="mono-meta">{{ metaBadge }}</span>
      </div>
    </div>

    <div v-else-if="context && !hasDecrypted && needsManualPrompt">
      <div class="result-header">
        <h2 class="panel-heading">{{ titleText }}</h2>
        <span class="mono-meta">{{ metaBadge }}</span>
      </div>

      <div v-if="context.meta.burnAfterRead" class="alert-banner alert-warning mt-4">
        <strong>Burn after read:</strong> Opening this clip will erase it from the server.
      </div>

      <form novalidate class="mt-4" @submit.prevent="handleRevealAndDecrypt">
        <div v-if="context.meta.hasPassphrase" class="field-group mb-4">
          <label for="claim-passphrase-input" class="field-label">Passphrase</label>
          <div class="input-with-btn">
            <input
              id="claim-passphrase-input"
              v-model="passphrase"
              :type="showPassphrase ? 'text' : 'password'"
              class="input-control"
              autocomplete="current-password"
              placeholder="Enter passphrase"
              :aria-invalid="Boolean(passphraseError)"
              aria-describedby="claim-passphrase-error"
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
          <p v-if="passphraseError" id="claim-passphrase-error" class="field-error" role="alert">
            {{ passphraseError }}
          </p>
        </div>

        <div class="result-actions">
          <button type="submit" class="btn btn-primary btn-lg" :disabled="isDecrypting">
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
              <path d="M7 11V7a5 5 0 0 1 9.9-1"></path>
            </svg>
            <span>{{ isDecrypting ? 'Decrypting...' : context.meta.hasPassphrase ? 'Unlock Clip' : 'Reveal One-Time Clip' }}</span>
          </button>
          <button type="button" class="btn btn-secondary" @click="emit('cancel')">Back</button>
        </div>
      </form>
    </div>

    <div v-else-if="hasDecrypted" class="result-panel">
      <div class="result-header">
        <div class="status-badge" :class="decryptedBurned ? 'status-burned' : 'status-success'">
          <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <polyline points="20 6 9 17 4 12"></polyline>
          </svg>
          <span>{{ decryptedStatusText }}</span>
        </div>
        <span class="mono-meta">{{ decryptedMeta }}</span>
      </div>

      <div class="field-group">
        <label for="decrypted-text" class="field-label">Decrypted Clipboard Content</label>
        <textarea id="decrypted-text" class="code-textarea" rows="10" readonly :value="decryptedText"></textarea>
      </div>

      <div class="result-actions">
        <button type="button" class="btn btn-primary btn-lg" @click="copyDecrypted">
          <svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
          </svg>
          <span>{{ copyLabel }}</span>
        </button>
        <button type="button" class="btn btn-secondary" @click="downloadTxt">Download .txt</button>
        <button type="button" class="btn btn-ghost" @click="wipeScreen">Clear Screen</button>
      </div>
    </div>

    <div v-else class="result-actions">
      <button type="button" class="btn btn-secondary" @click="emit('cancel')">Back to Clipboard</button>
    </div>
  </section>
</template>
