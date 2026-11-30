import { BrandMark } from "@/components/app-nav";
import type { ReactNode } from "react";

/** The frame of the pages without a session, the sign-in and an invitation's completion: the
 *  product's side on a plotting grid, the page's form on the other. */
export function AuthFrame({
  kicker,
  title,
  children,
}: {
  kicker: string;
  title: string;
  children: ReactNode;
}) {
  return (
    <main className="grid min-h-screen lg:grid-cols-[minmax(0,1fr)_minmax(26rem,34rem)]">
      <div className="cg-grid relative hidden flex-col justify-between overflow-hidden border-r border-line bg-sunken p-10 lg:flex">
        <BrandMark large />
        <div className="flex max-w-md flex-col gap-4">
          <span className="cg-eyebrow flex items-center gap-2">
            <span aria-hidden="true" className="h-[2px] w-6 bg-accent" />
            Detection and triage
          </span>
          <p className="cg-display text-[44px] leading-[0.95] text-ink">
            Signal,
            <br />
            <span className="text-ink-faint">not noise.</span>
          </p>
        </div>
        <div aria-hidden="true" className="flex items-end gap-[3px]">
          {[2, 3, 2, 4, 3, 5, 3, 2, 6, 3, 2, 3, 4, 2, 3, 2, 5, 3, 2, 2].map((sev, i) => (
            <span
              // biome-ignore lint/suspicious/noArrayIndexKey: a fixed decoration.
              key={i}
              className="w-[5px] rounded-[1px]"
              style={{
                height: `${8 + sev * 7}px`,
                backgroundColor: `rgb(var(--sev-${sev}) / 0.85)`,
              }}
            />
          ))}
        </div>
      </div>
      <div className="flex flex-col justify-center bg-surface px-6 py-12 sm:px-12">
        <div className="cg-rise mx-auto flex w-full max-w-sm flex-col gap-6">
          <div className="lg:hidden">
            <BrandMark />
          </div>
          <div className="flex flex-col gap-2">
            <span className="cg-eyebrow">{kicker}</span>
            <h1 className="cg-display text-[28px]">{title}</h1>
          </div>
          {children}
        </div>
      </div>
    </main>
  );
}
