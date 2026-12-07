<script lang="ts">
  import type { Snippet } from 'svelte';
  import { cn } from '$lib/utils';

  let { class: className = '', children }: { class?: string; children?: Snippet } = $props();
</script>

<div class={cn('rounded-xl border border-stone-800 bg-stone-900/80 p-6 text-stone-100 shadow-sm', className)}>
  {@render children?.()}
</div>
