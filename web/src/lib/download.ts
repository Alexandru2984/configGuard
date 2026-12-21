/** Offers a value as a JSON file whose name contains `title`. */
export function downloadJson(title: string, value: object) {
  const blob = new Blob([`${JSON.stringify(value, null, 2)}\n`], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  const name = title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  link.href = url;
  link.download = `configguard-${name || "report"}.json`;
  link.click();
  URL.revokeObjectURL(url);
}
