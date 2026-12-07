import * as React from 'react';
import { cn } from '@/lib/utils';

export function Alert({
  className,
  variant = 'default',
  ...props
}: React.HTMLAttributes<HTMLDivElement> & { variant?: 'default' | 'destructive' }) {
  return (
    <div
      role="alert"
      className={cn(
        'rounded-lg border px-4 py-3 text-sm',
        variant === 'destructive'
          ? 'border-red-700/60 bg-red-950/60 text-red-200'
          : 'border-stone-700 bg-stone-900 text-stone-200',
        className,
      )}
      {...props}
    />
  );
}
