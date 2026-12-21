import type { ReactNode } from "react";

/** A page of text. */
export function Prose({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="mx-auto w-full max-w-3xl px-4 py-10 sm:px-6">
      <h1 className="text-3xl font-bold">{title}</h1>
      <div className="mt-6 space-y-4 leading-relaxed [&_h2]:pt-6 [&_h2]:text-xl [&_h2]:font-bold [&_ul]:list-disc [&_ul]:space-y-1.5 [&_ul]:pl-5">
        {children}
      </div>
    </div>
  );
}
