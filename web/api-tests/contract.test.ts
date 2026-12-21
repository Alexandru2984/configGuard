/**
 * Checks a running server against `api/openapi.yaml`.
 *
 * CONFIGGUARD_URL is the server, by default http://127.0.0.1:8080. Set CONFIGGUARD_STORAGE=true when
 * it saves reports; otherwise the tests expect that saving is refused.
 */
import { readFileSync } from "node:fs";
import { Ajv2020 } from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

const base = `${process.env.CONFIGGUARD_URL ?? "http://127.0.0.1:8080"}/api/v1`;
const storage = process.env.CONFIGGUARD_STORAGE === "true";
const root = new URL("../../", import.meta.url);
const read = (path: string) => readFileSync(new URL(path, root), "utf8");

const contract = parse(read("api/openapi.yaml"));
const ajv = new Ajv2020({ strict: false, allErrors: true });
addFormats.default(ajv);
ajv.addSchema(contract, "contract");

function matches(schema: string, value: unknown) {
  const validate = ajv.getSchema(`contract#/components/schemas/${schema}`);
  if (!validate) throw new Error(`The contract has no schema ${schema}.`);
  validate(value);
  expect(validate.errors ?? []).toEqual([]);
}

const post = (path: string, body: string, headers: Record<string, string> = {}) =>
  fetch(base + path, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body,
  });

async function expectError(response: Response, status: number, code: string) {
  expect(response.status).toBe(status);
  const body = (await response.json()) as { error: { code: string; requestId: string } };
  matches("Error", body);
  expect(body.error.code).toBe(code);
  expect(response.headers.get("x-request-id")).toBe(body.error.requestId);
  return body.error;
}

const samples = ["three-tier", "misconfigured"];

describe("the contract", () => {
  it("accepts the sample policies", () => {
    for (const name of samples)
      matches("Policy", JSON.parse(read(`fixtures/policies/${name}.json`)));
  });

  it("describes health and version", async () => {
    matches("Health", await (await fetch(`${base}/health`)).json());
    const version = await (await fetch(`${base}/version`)).json();
    matches("Version", version);
    expect(version.storage.enabled).toBe(storage);
  });

  it("answers HEAD without a body", async () => {
    const response = await fetch(`${base}/health`, { method: "HEAD" });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("");
  });
});

describe("analysis", () => {
  it.each(samples)("reports what the engine reports for %s", async (name) => {
    const response = await post("/analyses", read(`fixtures/policies/${name}.json`));
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("access-control-allow-origin")).toBeNull();
    const body = await response.json();
    matches("Analysis", body);
    expect(body.id).toBeNull();
    const { work: _, ...report } = body.report;
    expect(report).toEqual(JSON.parse(read(`fixtures/expected/${name}.json`)));
  });

  it("validates without analyzing", async () => {
    const good = await (
      await post("/policies/validate", read("fixtures/policies/three-tier.json"))
    ).json();
    matches("Validation", good);
    expect(good.valid).toBe(true);
    const bad = await (await post("/policies/validate", '{"schemaVersion": 1}')).json();
    matches("Validation", bad);
    expect(bad).toMatchObject({ valid: false, policy: null });
  });
});

describe("errors", () => {
  it("rejects malformed and invalid documents", async () => {
    const malformed = await expectError(
      await post("/analyses", '{\n  "a": 01}'),
      400,
      "malformed_document",
    );
    expect(malformed).toMatchObject({ issues: [{ kind: "syntax", line: 2, column: 8 }] });
    await expectError(await post("/analyses", '{"a": 1, "a": 2}'), 400, "malformed_document");
    await expectError(await post("/analyses", "[".repeat(100_000)), 400, "malformed_document");
    await expectError(await post("/analyses", ""), 400, "malformed_document");
    await expectError(await post("/analyses", "{}"), 422, "invalid_policy");
  });

  it("rejects large documents, with and without a declared length", async () => {
    const large = " ".repeat(262_145);
    await expectError(await post("/analyses", large), 413, "document_too_large");
    const chunked = new Blob([large]).stream();
    const init = {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: chunked,
      duplex: "half",
    };
    await expectError(
      await fetch(`${base}/analyses`, init as RequestInit),
      413,
      "document_too_large",
    );
  });

  it("requires the JSON media type, which keeps other origins out", async () => {
    for (const type of ["text/plain", "application/x-www-form-urlencoded", "application/jsonp"]) {
      const response = await post("/analyses", "{}", { "Content-Type": type });
      await expectError(response, 415, "unsupported_media_type");
    }
    const ok = await post("/policies/validate", "{}", {
      "Content-Type": "Application/JSON; charset=utf-8",
    });
    expect(ok.status).toBe(200);
  });

  it("answers unknown addresses, methods and parameters", async () => {
    await expectError(await fetch(`${base}/nothing`), 404, "not_found");
    for (const id of ["x", "../health", "%27%20OR%201%3D1", "A".repeat(32), "0".repeat(33)]) {
      await expectError(
        await fetch(`${base}/analyses/${encodeURIComponent(id)}`),
        404,
        "not_found",
      );
    }
    const put = await fetch(`${base}/analyses`, { method: "PUT" });
    expect(put.headers.get("allow")).toBe("POST");
    await expectError(put, 405, "method_not_allowed");
    await expectError(await post("/analyses?sotre=true", "{}"), 400, "invalid_parameter");
  });
});

describe.runIf(storage)("saved reports", () => {
  const policy = read("fixtures/policies/misconfigured.json");

  it("can be read until they are deleted", async () => {
    const created = await post("/analyses?store=true", policy);
    expect(created.status).toBe(201);
    const analysis = await created.json();
    matches("Analysis", analysis);
    expect(created.headers.get("location")).toBe(`/api/v1/analyses/${analysis.id}`);
    expect(Date.parse(analysis.expiresAt)).toBeGreaterThan(Date.now());

    const url = `${base}/analyses/${analysis.id}`;
    expect(await (await fetch(url)).json()).toEqual(analysis);
    const findings = await (await fetch(`${url}/findings`)).json();
    matches("Findings", findings);
    expect(findings).toEqual({ id: analysis.id, findings: analysis.report.findings });

    expect((await fetch(url, { method: "DELETE" })).status).toBe(204);
    await expectError(await fetch(url), 404, "analysis_not_found");
    await expectError(await fetch(`${url}/findings`), 404, "analysis_not_found");
    await expectError(await fetch(url, { method: "DELETE" }), 404, "analysis_not_found");
  });

  it("have unpredictable identifiers", async () => {
    const ids = await Promise.all(
      Array.from(
        { length: 5 },
        async () => (await (await post("/analyses?store=true", policy)).json()).id,
      ),
    );
    expect(new Set(ids).size).toBe(5);
    await Promise.all(ids.map((id) => fetch(`${base}/analyses/${id}`, { method: "DELETE" })));
  });

  it("keep hostile text intact", async () => {
    const name = `'); DROP TABLE analyses; -- "<script>` + "\\ \t é 😀";
    const document = JSON.stringify({ schemaVersion: 1, name, defaultAction: "deny", rules: [] });
    const { id } = await (await post("/analyses?store=true", document)).json();
    const saved = await (await fetch(`${base}/analyses/${id}`)).json();
    expect(saved.report.policyName).toBe(name);
    await fetch(`${base}/analyses/${id}`, { method: "DELETE" });
  });
});

describe.runIf(!storage)("without storage", () => {
  it("refuses to save instead of pretending", async () => {
    const policy = read("fixtures/policies/three-tier.json");
    await expectError(await post("/analyses?store=true", policy), 409, "storage_disabled");
    await expectError(await fetch(`${base}/analyses/${"0".repeat(32)}`), 409, "storage_disabled");
  });
});
