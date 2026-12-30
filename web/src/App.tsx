import { lazy, Suspense, useEffect } from "react";
import { Link, Route, Switch, useLocation } from "wouter";
import { Layout } from "./components/Layout";
import { metadata, SITE_URL } from "./lib/routes";
import { Docs } from "./pages/Docs";
import { Home } from "./pages/Home";
import { Offline } from "./pages/Offline";
import { Privacy } from "./pages/Privacy";
import { SavedReport } from "./pages/SavedReport";

// The editor is most of the code, so other pages do not wait for it.
const Analyze = lazy(() => import("./pages/Analyze"));
const Compare = lazy(() => import("./pages/Compare"));
const Studio = lazy(() => import("./pages/Studio"));

export function App() {
  const [path] = useLocation();
  useEffect(() => {
    const page = metadata(path);
    document.title = page.title;
    document.querySelector('meta[name="description"]')?.setAttribute("content", page.description);
    document
      .querySelector('meta[name="robots"]')
      ?.setAttribute("content", page.indexable ? "index, follow" : "noindex, nofollow");
    const existing = document.querySelector<HTMLLinkElement>('link[rel="canonical"]');
    if (page.indexable) {
      const canonical = existing ?? document.createElement("link");
      canonical.rel = "canonical";
      canonical.href = `${SITE_URL}${path}`;
      if (!existing) document.head.append(canonical);
    } else existing?.remove();
    window.scrollTo(0, 0);
  }, [path]);
  return (
    <Layout>
      <Suspense fallback={<p className="p-6 text-soft">Loading…</p>}>
        <Switch>
          <Route path="/" component={Home} />
          <Route path="/analyze" component={Analyze} />
          <Route path="/compare" component={Compare} />
          <Route path="/studio" component={Studio} />
          <Route path="/report" component={SavedReport} />
          <Route path="/docs" component={Docs} />
          <Route path="/offline" component={Offline} />
          <Route path="/privacy" component={Privacy} />
          <Route>
            <div className="mx-auto max-w-2xl px-4 py-16">
              <h1 className="text-2xl font-bold">Page not found</h1>
              <p className="mt-2">
                <Link href="/" className="link">
                  Go to the start page
                </Link>
              </p>
            </div>
          </Route>
        </Switch>
      </Suspense>
    </Layout>
  );
}
