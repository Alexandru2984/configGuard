import { type ReactNode, useState } from "react";
import { Link, useRoute } from "wouter";

function NavLink({ href, children }: { href: string; children: ReactNode }) {
  const [active] = useRoute(href);
  return (
    <Link
      href={href}
      aria-current={active ? "page" : undefined}
      className={`rounded px-2 py-1 text-sm font-medium hover:underline ${active ? "underline decoration-2 underline-offset-6" : "opacity-80"}`}
    >
      {children}
    </Link>
  );
}

function ThemeButton() {
  const [theme, setTheme] = useState(document.documentElement.dataset.theme ?? "light");
  const other = theme === "dark" ? "light" : "dark";
  return (
    <button
      type="button"
      className="rounded p-1.5 opacity-80 hover:opacity-100"
      aria-label={`Use the ${other} theme`}
      onClick={() => {
        document.documentElement.dataset.theme = other;
        try {
          localStorage.setItem("theme", other);
        } catch {
          // Without storage the choice lasts until the page is closed.
        }
        setTheme(other);
      }}
    >
      <svg viewBox="0 0 20 20" className="size-5" aria-hidden="true">
        <circle cx="10" cy="10" r="7" fill="none" stroke="currentColor" strokeWidth="1.8" />
        <path d="M10 3a7 7 0 0 1 0 14z" fill="currentColor" />
      </svg>
    </button>
  );
}

export function Layout({ children }: { children: ReactNode }) {
  return (
    <div className="flex min-h-dvh flex-col">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:z-10 focus:m-2 focus:rounded focus:bg-page focus:text-ink focus:px-3 focus:py-2"
      >
        Skip to content
      </a>
      <header className="on-bar bg-bar text-on-bar">
        <div className="mx-auto flex max-w-[90rem] flex-wrap items-center gap-x-6 gap-y-1 px-4 py-2.5 sm:px-6">
          <Link href="/" className="flex items-center gap-2 font-bold [font-stretch:115%]">
            <img src="/icon.svg" alt="" className="size-6" />
            ConfigGuard
          </Link>
          <nav aria-label="Main" className="order-last flex w-full gap-1 sm:order-none sm:w-auto">
            <NavLink href="/analyze">Analyze</NavLink>
            <NavLink href="/compare">Compare</NavLink>
            <NavLink href="/docs">Documentation</NavLink>
            <NavLink href="/privacy">Privacy</NavLink>
          </nav>
          <div className="ml-auto">
            <ThemeButton />
          </div>
        </div>
      </header>
      <main id="main" className="flex flex-1 flex-col">
        {children}
      </main>
    </div>
  );
}
