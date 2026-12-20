import * as React from 'react'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/utils'

const buttonVariants = cva(
  'inline-flex items-center justify-center gap-2 rounded-lg text-sm font-medium transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#35D6E8]/60 disabled:pointer-events-none disabled:opacity-50 cursor-pointer',
  {
    variants: {
      variant: {
        primary:
          'bg-[#35D6E8] text-[#080B14] font-semibold hover:bg-[#4de0f0] active:scale-[0.99]',
        secondary:
          'bg-[#121B2B] text-slate-200 border border-[#253247] hover:bg-[#19253a] hover:border-[#354663]',
        ghost: 'text-slate-300 hover:bg-[#121B2B] hover:text-slate-100',
        danger:
          'bg-[#FB7185]/15 text-[#FB7185] border border-[#FB7185]/40 hover:bg-[#FB7185]/25',
      },
      size: {
        sm: 'h-8 px-3 text-xs',
        md: 'h-9 px-4',
        lg: 'h-10 px-5',
      },
    },
    defaultVariants: {
      variant: 'primary',
      size: 'md',
    },
  },
)

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, ...props }, ref) => (
    <button
      ref={ref}
      className={cn(buttonVariants({ variant, size }), className)}
      {...props}
    />
  ),
)
Button.displayName = 'Button'
