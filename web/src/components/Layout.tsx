import { type ReactNode, useState } from "react";
import { Link, useRoute } from "wouter";

function NavLink({ href, children }: { href: string; children: ReactNode }) {
  const [active] = useRoute(href);
  return (
    <Link
      href={href}
      aria-current={active ? "page" : undefined}
      className={`rounded-md px-3 py-2 text-sm font-medium hover:bg-white/10 ${active ? "bg-white/15" : "opacity-90"}`}
    >
      {children}
    </Link>
  );
}

function ThemeButton() {
  const [theme, setTheme] = useState(
    typeof document === "undefined" ? "light" : (document.documentElement.dataset.theme ?? "light"),
  );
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
      <button
        type="button"
        onClick={() => document.getElementById("main")?.focus()}
        className="sr-only focus:not-sr-only focus:absolute focus:z-10 focus:m-2 focus:rounded focus:bg-page focus:text-ink focus:px-3 focus:py-2"
      >
        Skip to content
      </button>
      <header className="on-bar border-b border-line bg-bar text-on-bar">
        <div className="mx-auto flex max-w-[90rem] flex-wrap items-center gap-x-6 gap-y-1 px-4 py-3 sm:px-6">
          <Link href="/" className="flex items-center gap-2 text-lg font-bold [font-stretch:115%]">
            <img src="/icon.svg" alt="" className="size-6" />
            ConfigGuard
          </Link>
          <nav
            aria-label="Main"
            className="order-last flex w-full flex-wrap gap-1 sm:order-none sm:w-auto"
          >
            <NavLink href="/analyze">Analyze</NavLink>
            <NavLink href="/studio">Studio</NavLink>
            <NavLink href="/compare">Compare</NavLink>
            <NavLink href="/docs">Documentation</NavLink>
            <NavLink href="/offline">Offline</NavLink>
          </nav>
          <div className="ml-auto">
            <ThemeButton />
          </div>
        </div>
      </header>
      <main id="main" tabIndex={-1} className="flex flex-1 flex-col">
        {children}
      </main>
      <footer className="border-t border-line bg-surface">
        <div className="mx-auto flex max-w-[90rem] flex-wrap items-center justify-between gap-3 px-4 py-4 text-sm text-soft sm:px-6">
          <span>ConfigGuard · Firewall policy analysis</span>
          <div className="flex flex-wrap gap-4">
            <Link href="/privacy" className="link">
              Privacy
            </Link>
            <Link href="/docs" className="link">
              Documentation
            </Link>
            <a href="https://github.com/Alexandru2984/configGuard" className="link">
              Source code
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
