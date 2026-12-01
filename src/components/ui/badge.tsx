import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";

import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center rounded-sm border border-white/10 forced-colors:border-solid forced-colors:border-[CanvasText] forced-colors:shadow-none px-2.5 py-0.5 text-xs font-bold uppercase tracking-widest transition-colors focus:outline-none focus:ring-2 focus:ring-ring focus:ring-offset-2 focus-visible:outline-none forced-colors:focus-visible:outline forced-colors:focus-visible:outline-2 forced-colors:focus-visible:outline-[Highlight]",
  {
    variants: {
      variant: {
        default:
          "border-transparent forced-colors:border-[CanvasText] bg-primary text-primary-foreground hover:bg-primary/80 shadow-[0_0_10px_rgba(229,9,20,0.3)]",
        secondary:
          "border-transparent forced-colors:border-[CanvasText] bg-secondary text-secondary-foreground hover:bg-secondary/80",
        destructive:
          "border-transparent forced-colors:border-[CanvasText] bg-destructive text-destructive-foreground hover:bg-destructive/80",
        outline: "text-foreground forced-colors:border-[CanvasText]",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLDivElement>, VariantProps<typeof badgeVariants> {}

function Badge({ className, variant, ...props }: BadgeProps) {
  return (
    <div
      data-forced-colors-badge=""
      className={cn(badgeVariants({ variant }), className)}
      {...props}
    />
  );
}

export { Badge, badgeVariants };
