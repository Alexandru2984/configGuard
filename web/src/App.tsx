import { lazy, Suspense, useEffect } from "react";
import { Link, Route, Switch, useLocation } from "wouter";
import { Layout } from "./components/Layout";
import { Docs } from "./pages/Docs";
import { Home } from "./pages/Home";
import { Privacy } from "./pages/Privacy";
import { SavedReport } from "./pages/SavedReport";

// The editor is most of the code, so other pages do not wait for it.
const Analyze = lazy(() => import("./pages/Analyze"));
const Compare = lazy(() => import("./pages/Compare"));

const titles: Record<string, string> = {
  "/": "ConfigGuard",
  "/analyze": "Analyze a policy · ConfigGuard",
  "/compare": "Compare two versions · ConfigGuard",
  "/report": "Saved report · ConfigGuard",
  "/docs": "Documentation · ConfigGuard",
  "/privacy": "Privacy · ConfigGuard",
};

export function App() {
  const [path] = useLocation();
  useEffect(() => {
    document.title = titles[path] ?? "Page not found · ConfigGuard";
    window.scrollTo(0, 0);
  }, [path]);
  return (
    <Layout>
      <Suspense fallback={<p className="p-6 text-soft">Loading…</p>}>
        <Switch>
          <Route path="/" component={Home} />
          <Route path="/analyze" component={Analyze} />
          <Route path="/compare" component={Compare} />
          <Route path="/report" component={SavedReport} />
          <Route path="/docs" component={Docs} />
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
