<script lang="ts">
  import type { Snippet } from 'svelte';
  import type { HTMLButtonAttributes } from 'svelte/elements';
  import { tv, type VariantProps } from 'tailwind-variants';
  import { cn } from '$lib/utils';

  const buttonVariants = tv({
    base: 'inline-flex items-center justify-center rounded-md text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500 disabled:pointer-events-none disabled:opacity-50 cursor-pointer',
    variants: {
      variant: {
        default: 'bg-orange-600 text-white hover:bg-orange-500',
        destructive: 'bg-red-700 text-white hover:bg-red-600',
        outline: 'border border-stone-700 bg-stone-900 text-stone-100 hover:bg-stone-800',
        secondary: 'bg-stone-800 text-stone-100 hover:bg-stone-700',
      },
      size: {
        default: 'h-9 px-4 py-2',
        sm: 'h-8 px-3 text-xs',
      },
    },
    defaultVariants: {
      variant: 'default',
      size: 'default',
    },
  });

  type Variants = VariantProps<typeof buttonVariants>;

  interface Props extends HTMLButtonAttributes {
    variant?: Variants['variant'];
    size?: Variants['size'];
    children?: Snippet;
  }

  let {
    class: className = '',
    variant = 'default',
    size = 'default',
    children,
    ...rest
  }: Props = $props();
</script>

<button class={cn(buttonVariants({ variant, size }), className)} {...rest}>
  {@render children?.()}
</button>
