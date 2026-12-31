<script setup>
import { ref, onMounted, nextTick } from 'vue';
import SendPanel from './components/SendPanel.vue';
import ReceivePanel from './components/ReceivePanel.vue';
import ClaimPanel from './components/ClaimPanel.vue';

const activeView = ref('send'); // 'send' | 'receive' | 'claim'
const globalAnnouncement = ref('');
const cryptoUnavailable = ref(!window.crypto || !window.crypto.subtle);
const claimContext = ref(null);
const claimInitialError = ref('');

const sendPanelRef = ref(null);
const receivePanelRef = ref(null);

function announce(msg) {
  globalAnnouncement.value = msg;
}

function goHome() {
  if (window.location.pathname !== '/') {
    window.history.pushState(null, '', '/');
  }
  activeView.value = 'send';
  claimContext.value = null;
  claimInitialError.value = '';
  nextTick(() => sendPanelRef.value?.resetForm?.());
}

function selectTab(tab) {
  if (window.location.pathname !== '/') {
    window.history.pushState(null, '', '/');
  }
  activeView.value = tab;
  claimContext.value = null;
  claimInitialError.value = '';
  if (tab === 'receive') {
    nextTick(() => receivePanelRef.value?.focusInput?.());
  }
}

function handleCodeFound(ctx) {
  claimContext.value = ctx;
  claimInitialError.value = '';
  activeView.value = 'claim';
}

function handleClaimCancel() {
  claimContext.value = null;
  claimInitialError.value = '';
  if (window.location.pathname !== '/') {
    window.history.pushState(null, '', '/');
  }
  activeView.value = 'receive';
}

function handleWipe() {
  claimContext.value = null;
  claimInitialError.value = '';
  if (window.location.pathname !== '/') {
    window.history.pushState(null, '', '/');
  }
  activeView.value = 'send';
  announce('Decrypted text cleared from screen.');
}

onMounted(async () => {
  const match = window.location.pathname.match(/^\/c\/([A-Za-z0-9_-]{22,44})$/);
  if (!match) {
    const params = new URLSearchParams(window.location.search);
    if (params.get('mode') === 'receive') {
      activeView.value = 'receive';
      await nextTick();
      receivePanelRef.value?.focusInput?.();
    }
    return;
  }

  const clipId = match[1];
  const fragmentKey = window.location.hash.replace(/^#/, '').trim();
  activeView.value = 'claim';

  if (!fragmentKey) {
    claimInitialError.value =
      'The decryption key (#fragment) is missing from this URL. Ask the sender for the complete link.';
    return;
  }

  try {
    const res = await fetch(`/api/clips/${encodeURIComponent(clipId)}/meta`);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || 'This clip has expired, been burned, or does not exist.');
    }
    claimContext.value = {
      mode: 'link',
      id: clipId,
      fragmentKey,
      meta: data,
    };
  } catch (err) {
    claimInitialError.value = err?.message || 'Clip not found.';
  }
});
</script>

<template>
  <div class="app-root">
    <a class="skip-link" href="#main-content">Skip to main content</a>

    <header class="site-header">
      <div class="container header-inner">
        <button type="button" class="brand" @click="goHome">
          <svg class="brand-icon" viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="8" y="2" width="8" height="4" rx="1" ry="1"></rect>
            <path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"></path>
            <rect x="9" y="12" width="6" height="5" rx="1"></rect>
            <path d="M10.5 12v-1.5a1.5 1.5 0 0 1 3 0V12"></path>
          </svg>
          <span class="brand-name">Online Clipboard</span>
        </button>

        <nav class="mode-tabs" role="tablist" aria-label="Clipboard actions">
          <button
            id="tab-send"
            type="button"
            class="tab-btn"
            :class="{ 'is-active': activeView === 'send' }"
            role="tab"
            :aria-selected="activeView === 'send'"
            aria-controls="panel-send"
            @click="selectTab('send')"
          >
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path>
              <polyline points="17 8 12 3 7 8"></polyline>
              <line x1="12" y1="3" x2="12" y2="15"></line>
            </svg>
            <span>Send Text</span>
          </button>
          <button
            id="tab-receive"
            type="button"
            class="tab-btn"
            :class="{ 'is-active': activeView === 'receive' }"
            role="tab"
            :aria-selected="activeView === 'receive'"
            aria-controls="panel-receive"
            @click="selectTab('receive')"
          >
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path>
              <polyline points="7 10 12 15 17 10"></polyline>
              <line x1="12" y1="15" x2="12" y2="3"></line>
            </svg>
            <span>Retrieve by Code</span>
          </button>
        </nav>
      </div>
    </header>

    <main id="main-content" class="container main-shell">
      <h1 class="sr-only">Online Clipboard</h1>
      <div class="sr-only" role="status" aria-live="polite" aria-atomic="true">
        {{ globalAnnouncement }}
      </div>

      <div v-if="cryptoUnavailable" class="alert-banner alert-danger" role="alert">
        <strong>HTTPS required:</strong> Open Online Clipboard over HTTPS or <code>localhost</code> to encrypt and decrypt.
      </div>

      <SendPanel v-if="activeView === 'send'" ref="sendPanelRef" @announce="announce" />
      <ReceivePanel v-else-if="activeView === 'receive'" ref="receivePanelRef" @found="handleCodeFound" />
      <ClaimPanel
        v-else
        :context="claimContext"
        :initial-error="claimInitialError"
        @cancel="handleClaimCancel"
        @wipe="handleWipe"
        @announce="announce"
      />
    </main>

    <footer class="site-footer container">
      <p>Online Clipboard &middot; End-to-end encrypted</p>
    </footer>
  </div>
</template>
