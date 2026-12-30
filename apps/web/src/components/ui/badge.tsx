import { cva, type VariantProps } from "class-variance-authority";
import type { HTMLAttributes } from "react";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap transition-colors",
  {
    variants: {
      variant: {
        default: "border-transparent bg-primary/15 text-primary",
        secondary: "border-border bg-secondary text-secondary-foreground",
        outline: "border-border text-foreground",
        critical: "border-red-500/40 bg-red-500/15 text-red-400 dark:text-red-300",
        high: "border-orange-500/40 bg-orange-500/15 text-orange-500 dark:text-orange-300",
        medium: "border-amber-500/40 bg-amber-500/15 text-amber-600 dark:text-amber-300",
        low: "border-sky-500/40 bg-sky-500/15 text-sky-600 dark:text-sky-300",
        success: "border-emerald-500/40 bg-emerald-500/15 text-emerald-600 dark:text-emerald-300",
        warning: "border-amber-500/40 bg-amber-500/15 text-amber-600 dark:text-amber-300",
        danger: "border-red-500/40 bg-red-500/15 text-red-500 dark:text-red-300",
        muted: "border-border bg-muted text-muted-foreground",
      },
    },
    defaultVariants: {
      variant: "secondary",
    },
  },
);

export interface BadgeProps extends HTMLAttributes<HTMLSpanElement>, VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}

export function SeverityBadge({ severity, label }: { severity: string | null | undefined; label?: string }) {
  const s = (severity || "").toLowerCase();
  const variant =
    s === "critical"
      ? "critical"
      : s === "high"
        ? "high"
        : s === "medium"
          ? "medium"
          : s === "low"
            ? "low"
            : "muted";
  return <Badge variant={variant}>{label || (severity ? severity.toUpperCase() : "UNKNOWN")}</Badge>;
}

export function StatusBadge({ status }: { status: string | null | undefined }) {
  const s = (status || "").toLowerCase();
  let variant: BadgeProps["variant"] = "secondary";
  if (["completed", "approved", "resolved", "ok", "configured", "primary", "passed"].includes(s)) {
    variant = "success";
  } else if (["running", "queued", "validating", "ready_for_review", "pull_request_opened", "in_review"].includes(s)) {
    variant = "default";
  } else if (["failed", "rejected", "error"].includes(s)) {
    variant = "danger";
  } else if (["needs_review", "fallback", "open", "degraded"].includes(s)) {
    variant = "warning";
  } else if (["false_positive", "accepted_risk"].includes(s)) {
    variant = "muted";
  }
  const text = (status || "unknown").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
  return <Badge variant={variant}>{text}</Badge>;
}
