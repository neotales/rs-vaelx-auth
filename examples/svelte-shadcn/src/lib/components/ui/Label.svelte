<script lang="ts">
  import type { Snippet } from 'svelte';
  let { for: htmlFor = undefined, children }: { for?: string; children?: Snippet } = $props();
</script>

<label for={htmlFor} class="text-sm font-medium leading-none text-stone-200">
  {@render children?.()}
</label>
