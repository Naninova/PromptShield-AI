import * as React from 'react'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/utils'

const badgeVariants = cva(
  'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold tracking-wide transition-colors',
  {
    variants: {
      variant: {
        default: 'border-[#253247] bg-[#0E1422] text-slate-200',
        cyan: 'border-[#35D6E8]/40 bg-[#35D6E8]/10 text-[#35D6E8]',
        violet: 'border-[#8B7CFF]/40 bg-[#8B7CFF]/10 text-[#8B7CFF]',
        success: 'border-[#35D399]/40 bg-[#35D399]/10 text-[#35D399]',
        warning: 'border-[#FBBF24]/40 bg-[#FBBF24]/10 text-[#FBBF24]',
        danger: 'border-[#FB7185]/40 bg-[#FB7185]/10 text-[#FB7185]',
      },
    },
    defaultVariants: {
      variant: 'default',
    },
  },
)

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />
}

export function decisionVariant(decision: string): BadgeProps['variant'] {
  if (decision === 'ALLOW') return 'success'
  if (decision === 'WARN') return 'warning'
  if (decision === 'BLOCK') return 'danger'
  return 'default'
}
