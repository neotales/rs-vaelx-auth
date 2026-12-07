<script lang="ts">
  import type { Snippet } from 'svelte';
  let { variant = 'default', 'data-testid': testId = undefined, children }: {
    variant?: 'default' | 'destructive';
    'data-testid'?: string;
    children?: Snippet;
  } = $props();
</script>

<div
  role="alert"
  data-testid={testId}
  class={variant === 'destructive'
    ? 'rounded-lg border border-red-700/60 bg-red-950/60 px-4 py-3 text-sm text-red-200'
    : 'rounded-lg border border-stone-700 bg-stone-900 px-4 py-3 text-sm text-stone-200'}
>
  {@render children?.()}
</div>
