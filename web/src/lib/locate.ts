import { json } from "@codemirror/lang-json";
import { ensureSyntaxTree } from "@codemirror/language";
import type { EditorState } from "@codemirror/state";

type Node = NonNullable<ReturnType<typeof ensureSyntaxTree>>["topNode"];

export interface Range {
  from: number;
  to: number;
}

function text(state: EditorState, node: Node): unknown {
  try {
    return JSON.parse(state.sliceDoc(node.from, node.to));
  } catch {
    return undefined;
  }
}

function propertyValue(property: Node): Node | null {
  const last = property.lastChild;
  return last && last.name !== "PropertyName" ? last : null;
}

function child(state: EditorState, node: Node, key: string): Node | null {
  if (node.name === "Object") {
    const property = node
      .getChildren("Property")
      .find((p) => p.firstChild && text(state, p.firstChild) === key);
    return property ? propertyValue(property) : null;
  }
  if (node.name === "Array") {
    let index = Number(key);
    for (let item = node.firstChild; item; item = item.nextSibling) {
      if (item.name === "[" || item.name === "]" || item.name === "," || item.type.isError)
        continue;
      if (index === 0) return item;
      index -= 1;
    }
  }
  return null;
}

function root(state: EditorState): Node | null {
  return ensureSyntaxTree(state, state.doc.length, 1000)?.topNode.firstChild ?? null;
}

/** The text of the value that a JSON Pointer refers to, or of its closest existing ancestor. */
export function locatePointer(state: EditorState, pointer: string): Range | null {
  let node = root(state);
  if (!node) return null;
  for (const token of pointer.split("/").slice(1)) {
    const next = child(state, node, token.replaceAll("~1", "/").replaceAll("~0", "~"));
    if (!next) break;
    node = next;
  }
  return { from: node.from, to: node.to };
}

/** The rules or invariants with the given identifiers, in document order. */
export function locateAll(state: EditorState, list: string, ids: Set<string>): Range[] {
  const top = root(state);
  const items = top && child(state, top, list);
  const ranges: Range[] = [];
  for (let item = items?.firstChild; item; item = item.nextSibling) {
    const value = item.name === "Object" ? child(state, item, "id") : null;
    const id = value && text(state, value);
    if (typeof id === "string" && ids.has(id)) ranges.push({ from: item.from, to: item.to });
  }
  return ranges;
}

/** The rule or invariant with the given identifier. */
export function locateById(state: EditorState, list: string, id: string): Range | null {
  return locateAll(state, list, new Set([id]))[0] ?? null;
}

export const language = json();
