import { expect, it } from "vitest";

// Run only against an empty, disposable database with the configured quota.
const count = process.env.CONFIGGUARD_TEST_STORAGE_LIMIT;
const bytes = process.env.CONFIGGUARD_TEST_STORAGE_BYTES;
const target = process.env.CONFIGGUARD_URL;
if (!target) throw new Error("Set CONFIGGUARD_URL to an isolated API test instance.");
const base = `${target}/api/v1`;
const policy = JSON.stringify({
  schemaVersion: 1,
  name: "quota-test",
  defaultAction: "deny",
  rules: [],
});

async function checkCapacity(expected: number) {
  const ids: string[] = [];
  try {
    const results = await Promise.all(
      Array.from({ length: 5 }, async () => {
        const response = await fetch(`${base}/analyses?store=true`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: policy,
        });
        const body = await response.json();
        if (response.status === 201) ids.push(body.id);
        return { status: response.status, code: body.error?.code };
      }),
    );
    expect(ids).toHaveLength(expected);
    expect(
      results.filter((result) => result.status === 503 && result.code === "storage_full"),
    ).toHaveLength(5 - expected);
  } finally {
    await Promise.all(
      ids.map((id) =>
        fetch(`${base}/reports`, { method: "DELETE", headers: { "X-Report-Id": id } }),
      ),
    );
  }
}

it.runIf(count === "2")("does not exceed the count quota under concurrent saves", () =>
  checkCapacity(2),
);
it.runIf(bytes === "1")("rejects reports above the stored byte budget", () => checkCapacity(0));
