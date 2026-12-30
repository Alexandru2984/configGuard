import { readFile, rm, writeFile } from "node:fs/promises";
import { renderToStaticMarkup } from "react-dom/server";
import { Link, Router } from "wouter";
import { Layout } from "./components/Layout";
import { metadata, pagePaths, SITE_URL } from "./lib/routes";
import { Docs } from "./pages/Docs";
import { Home } from "./pages/Home";
import { Offline } from "./pages/Offline";
import { Privacy } from "./pages/Privacy";

function Content({ path }: { path: string }) {
  if (path === "/") return <Home />;
  if (path === "/docs") return <Docs />;
  if (path === "/offline") return <Offline />;
  if (path === "/privacy") return <Privacy />;
  const page = metadata(path);
  return (
    <section className="mx-auto w-full max-w-3xl px-4 py-12">
      <h1 className="text-3xl font-bold">{page.title.split(" | ")[0]}</h1>
      <p className="mt-4 leading-relaxed text-soft">{page.description}</p>
      {path === "/404" ? (
        <Link href="/" className="link">
          Return home
        </Link>
      ) : (
        <p className="mt-4">Enable JavaScript to use this workspace.</p>
      )}
    </section>
  );
}

const template = await readFile("dist/index.html", "utf8");
for (const path of [...pagePaths, "/404"]) {
  const page = metadata(path);
  const body = renderToStaticMarkup(
    <Router ssrPath={path} ssrSearch="">
      <Layout>
        <Content path={path} />
      </Layout>
    </Router>,
  );
  const head = renderToStaticMarkup(
    <>
      <title>{page.title}</title>
      <meta name="description" content={page.description} />
      <meta name="robots" content={page.indexable ? "index, follow" : "noindex, nofollow"} />
      {page.indexable && <link rel="canonical" href={`${SITE_URL}${path}`} />}
      <meta property="og:type" content="website" />
      <meta property="og:site_name" content="ConfigGuard" />
      <meta property="og:title" content={page.title} />
      <meta property="og:description" content={page.description} />
      {page.indexable && <meta property="og:url" content={`${SITE_URL}${path}`} />}
    </>,
  );
  // The head is generated from static metadata, while the page body is real React markup.
  const output = template
    .replace(/<meta\s+name="description"[^>]*>/s, "")
    .replace(/<title>.*?<\/title>/s, () => head)
    .replace('<div id="root"></div>', () => `<div id="root">${body}</div>`);
  if (!output.includes(`id="root">${body}`)) throw new Error("Missing app root");
  await writeFile(`dist/${path === "/" ? "index" : path.slice(1)}.html`, output);
}
const urls = pagePaths
  .filter((path) => metadata(path).indexable)
  .map((path) => `<url><loc>${SITE_URL}${path}</loc></url>`)
  .join("\n");
await writeFile(
  "dist/sitemap.xml",
  `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`,
);
await writeFile(
  "dist/robots.txt",
  `User-agent: *\nDisallow: /api/\nSitemap: ${SITE_URL}/sitemap.xml\n`,
);
await rm(".prerender", { recursive: true, force: true });
