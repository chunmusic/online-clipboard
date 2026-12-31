<script setup>
import { ref, nextTick } from 'vue';
import { CODE_LENGTH, normalizeShortCode, computeLookupHash } from '@shared/crypto-core.js';

const emit = defineEmits(['found']);

const rawCode = ref('');
const isChecking = ref(false);
const errorSummary = ref('');
const fieldError = ref('');
const errorSummaryEl = ref(null);
const inputEl = ref(null);

function handleInput(event) {
  const clean = normalizeShortCode(event.target.value).slice(0, CODE_LENGTH);
  rawCode.value = clean.length > 4 ? `${clean.slice(0, 4)}-${clean.slice(4)}` : clean;
  if (clean.length === CODE_LENGTH) {
    fieldError.value = '';
    errorSummary.value = '';
  }
}

async function handleLookup() {
  errorSummary.value = '';
  fieldError.value = '';

  const normalized = normalizeShortCode(rawCode.value);
  if (normalized.length !== CODE_LENGTH) {
    fieldError.value = 'Enter all 8 characters of the code (e.g., K7M9-P4X2).';
    errorSummary.value = 'Invalid code length. Expected 8 characters.';
    await nextTick();
    errorSummaryEl.value?.focus();
    return;
  }

  const formattedCode = `${normalized.slice(0, 4)}-${normalized.slice(4, 8)}`;
  rawCode.value = formattedCode;
  isChecking.value = true;

  try {
    const lookupHash = await computeLookupHash(normalized);
    const res = await fetch('/api/codes/meta', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ lookupHash }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || 'No active clip matches that code.');
    }
    emit('found', {
      mode: 'code',
      shortCode: formattedCode,
      lookupHash,
      meta: data,
    });
  } catch (err) {
    errorSummary.value = err?.message || 'Could not locate clip.';
    await nextTick();
    errorSummaryEl.value?.focus();
  } finally {
    isChecking.value = false;
  }
}

function focusInput() {
  inputEl.value?.focus();
}

defineExpose({ focusInput });
</script>

<template>
  <section id="panel-receive" class="card-panel" role="tabpanel" aria-labelledby="tab-receive">
    <form novalidate @submit.prevent="handleLookup">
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
        <label for="retrieve-code-input" class="field-label">8-Character Retrieval Code</label>
        <div class="code-input-row">
          <input
            id="retrieve-code-input"
            ref="inputEl"
            :value="rawCode"
            type="text"
            class="input-control input-code"
            placeholder="XXXX-YYYY"
            maxlength="11"
            autocomplete="off"
            spellcheck="false"
            :aria-invalid="Boolean(fieldError)"
            aria-describedby="retrieve-code-help retrieve-code-error"
            required
            @input="handleInput"
          >
          <button type="submit" class="btn btn-primary" :disabled="isChecking">
            {{ isChecking ? 'Checking...' : 'Find Clip' }}
          </button>
        </div>
        <p id="retrieve-code-help" class="field-help">
          Checking a code verifies whether it exists without burning a one-time clip.
        </p>
        <p v-if="fieldError" id="retrieve-code-error" class="field-error" role="alert">
          {{ fieldError }}
        </p>
      </div>
    </form>
  </section>
</template>
