<script setup>
import { computed } from 'vue';
import qrcode from 'qrcode-generator';

const props = defineProps({
  value: {
    type: String,
    required: true,
  },
  caption: {
    type: String,
    default: 'Scan to open',
  },
});

const qrData = computed(() => {
  const qr = qrcode(0, 'M');
  qr.addData(props.value);
  qr.make();
  const count = qr.getModuleCount();
  const margin = 2;
  const size = count + margin * 2;
  const parts = [];
  for (let r = 0; r < count; r++) {
    for (let c = 0; c < count; c++) {
      if (qr.isDark(r, c)) {
        parts.push(`M${c + margin},${r + margin}h1v1h-1z`);
      }
    }
  }
  return { size, path: parts.join('') };
});
</script>

<template>
  <div class="qr-box" aria-label="QR code for quick handoff">
    <svg
      class="qr-svg"
      :viewBox="`0 0 ${qrData.size} ${qrData.size}`"
      role="img"
      aria-label="QR code for clipboard handoff"
    >
      <rect :width="qrData.size" :height="qrData.size" fill="#FFFFFF" />
      <path :d="qrData.path" fill="#0F172A" />
    </svg>
    <span class="qr-caption">{{ caption }}</span>
  </div>
</template>
