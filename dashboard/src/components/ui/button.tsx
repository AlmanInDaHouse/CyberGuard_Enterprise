import { cn } from "@/lib/utils";
import { type VariantProps, cva } from "class-variance-authority";
import { type ButtonHTMLAttributes, forwardRef } from "react";

/** The dashboard's button (dashboard/README.md, *Visual design*): `primary`, the accent, for a
 *  view's one main action; `secondary` for the actions of a row or a control; `ghost` for a
 *  way out (Cancel, Done); `danger` for an action that takes something away. */
export const buttonVariants = cva(
  "inline-flex shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded font-semibold tracking-[0.01em] transition-[background-color,border-color,color,box-shadow] duration-100 disabled:cursor-not-allowed disabled:opacity-45 [font-stretch:104%]",
  {
    variants: {
      variant: {
        primary:
          "bg-accent text-accent-ink shadow-[inset_0_-1px_0_rgb(0_0_0/0.18)] hover:bg-accent-hover",
        secondary:
          "border border-line-strong bg-raised text-ink hover:border-ink-faint hover:bg-sunken",
        ghost: "text-ink-muted hover:bg-sunken hover:text-ink",
        danger:
          "bg-danger text-raised shadow-[inset_0_-1px_0_rgb(0_0_0/0.2)] hover:bg-danger/90 dark:text-canvas",
      },
      size: {
        md: "h-9 px-4 text-[13px]",
        sm: "h-[1.85rem] px-2.5 text-[12px]",
      },
    },
    defaultVariants: { variant: "primary", size: "md" },
  },
);

export type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> &
  VariantProps<typeof buttonVariants>;

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { className, type = "button", variant, size, ...props },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      className={cn(buttonVariants({ variant, size }), className)}
      {...props}
    />
  );
});
