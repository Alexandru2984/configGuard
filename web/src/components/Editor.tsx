import { defaultKeymap, history, historyKeymap } from "@codemirror/commands";
import { jsonParseLinter } from "@codemirror/lang-json";
import { bracketMatching, HighlightStyle, syntaxHighlighting } from "@codemirror/language";
import { linter, lintGutter } from "@codemirror/lint";
import {
  Compartment,
  EditorState,
  type Extension,
  type Range as Marked,
  StateEffect,
  StateField,
  Text,
} from "@codemirror/state";
import {
  Decoration,
  type DecorationSet,
  drawSelection,
  EditorView,
  highlightActiveLine,
  highlightActiveLineGutter,
  keymap,
  lineNumbers,
  MatchDecorator,
  placeholder,
  ViewPlugin,
  type ViewUpdate,
  WidgetType,
} from "@codemirror/view";
import { tags } from "@lezer/highlight";
import { type Ref, useEffect, useImperativeHandle, useRef } from "react";
import type { RuleFormat } from "../api/types";
import { language, locateAll, locateById, locatePointer, type Range } from "../lib/locate";
import { type LineNote, ruleFormat, SIGN_LENGTH } from "../lib/rules";

export interface EditorHandle {
  getText(): string;
  setText(text: string): void;
  revealPointer(pointer: string): void;
  /** Without a column, the whole line is selected. */
  revealPosition(line: number, column: number | null): void;
  revealRule(id: string): void;
  /** Marks rules that are never used, until the text changes. */
  markUnused(ids: string[]): void;
  /** Writes notes behind lines, until the text changes. */
  markLines(notes: LineNote[]): void;
}

/** Colors are custom properties, so the editor follows the page theme by itself. */
const theme = EditorView.theme({
  "&": { height: "100%", backgroundColor: "var(--sunken)", color: "var(--ink)", fontSize: "13px" },
  "&.cm-focused": { outline: "2px solid var(--ink)", outlineOffset: "-2px" },
  ".cm-scroller": {
    fontFamily: '"JetBrains Mono Variable", ui-monospace, monospace',
    lineHeight: "1.6",
  },
  ".cm-content": { caretColor: "var(--ink)", padding: "12px 0" },
  ".cm-cursor": { borderLeftColor: "var(--ink)" },
  ".cm-gutters": {
    backgroundColor: "var(--sunken)",
    color: "var(--soft)",
    borderColor: "var(--line)",
  },
  ".cm-placeholder": { color: "var(--soft)" },
  ".cm-allow": { color: "var(--allow)", fontWeight: "600" },
  ".cm-deny": { color: "var(--deny)", fontWeight: "600" },
  ".cm-unused, .cm-unused span": { color: "var(--soft)", fontWeight: "400" },
  ".cm-unused .cm-note": { marginLeft: "2ch", fontFamily: '"Archivo Variable", sans-serif' },
  ".cm-unused .cm-warning": { color: "var(--warn)", fontWeight: "600" },
  ".cm-activeLine, .cm-activeLineGutter": {
    backgroundColor: "color-mix(in srgb, var(--ink) 6%, transparent)",
  },
  "&.cm-focused .cm-selectionBackground, .cm-selectionBackground": {
    backgroundColor: "color-mix(in srgb, var(--ink) 20%, transparent) !important",
  },
  ".cm-tooltip": {
    backgroundColor: "var(--page)",
    color: "var(--ink)",
    borderColor: "var(--line)",
  },
});

const highlight = HighlightStyle.define([
  { tag: tags.propertyName, color: "var(--soft)" },
  { tag: [tags.separator, tags.brace, tags.squareBracket], color: "var(--soft)" },
]);

/** Colors words by whether the first group matches. */
function colorActions(regexp: RegExp): Extension {
  const actions = new MatchDecorator({
    regexp,
    decoration: (match) => Decoration.mark({ class: match[1] ? "cm-allow" : "cm-deny" }),
  });
  return ViewPlugin.fromClass(
    class {
      decorations: DecorationSet;
      constructor(view: EditorView) {
        this.decorations = actions.createDeco(view);
      }
      update(update: ViewUpdate) {
        this.decorations = actions.updateDeco(update, this.decorations);
      }
    },
    { decorations: (plugin) => plugin.decorations },
  );
}

/**
 * Policies and AWS security groups are JSON and are checked while typing. Other rules are plain text. Allow and deny are
 * the only colored words, as everywhere else.
 */
const json = [language, linter(jsonParseLinter())];
const formats: Record<RuleFormat | "policy", Extension> = {
  policy: [json, colorActions(/"(?:(allow)|deny)"/g)],
  iptables: colorActions(/-j (?:(ACCEPT)|DROP|REJECT)\b/g),
  nftables: colorActions(/\b(?:(accept)|drop|reject)\b/g),
  "aws-security-groups": json,
  "azure-nsg": json,
  ufw: colorActions(/\b(?:(ALLOW)|DENY|REJECT|LIMIT)\b/g),
  firewalld: [],
};
const format = new Compartment();

function formatOf(document: Text): Extension {
  return formats[ruleFormat(document.sliceString(0, SIGN_LENGTH)) ?? "policy"];
}

/** Switches the format together with the change that makes it necessary. */
const detectFormat = EditorState.transactionExtender.of((transaction) => {
  if (!transaction.docChanged) return null;
  const next = formatOf(transaction.newDoc);
  if (next === formatOf(transaction.startState.doc)) return null;
  return { effects: format.reconfigure(next) };
});

class Note extends WidgetType {
  constructor(
    readonly text: string,
    readonly warning: boolean,
  ) {
    super();
  }

  override eq(other: Note) {
    return other.text === this.text && other.warning === this.warning;
  }

  toDOM() {
    const note = document.createElement("span");
    note.className = this.warning ? "cm-note cm-warning" : "cm-note";
    note.textContent = this.text;
    return note;
  }
}

const setNotes = StateEffect.define<(Range & Omit<LineNote, "line">)[]>();

/** Rules without effect, faded and with the reason behind their first line. */
const ruleNotes = StateField.define<DecorationSet>({
  create: () => Decoration.none,
  update(marks, transaction) {
    for (const effect of transaction.effects) {
      if (!effect.is(setNotes)) continue;
      const found: Marked<Decoration>[] = [];
      for (const { from, to, text, warning } of effect.value) {
        const doc = transaction.state.doc;
        const first = doc.lineAt(from);
        for (let n = first.number; n <= doc.lineAt(to).number; n++) {
          found.push(Decoration.line({ class: "cm-unused" }).range(doc.line(n).from));
        }
        found.push(Decoration.widget({ widget: new Note(text, warning), side: 1 }).range(first.to));
      }
      return Decoration.set(found, true);
    }
    // The marks belong to the text that was analyzed.
    return transaction.docChanged ? Decoration.none : marks;
  },
  provide: (field) => EditorView.decorations.from(field),
});

function select(view: EditorView, range: Range | null) {
  if (!range) return;
  view.dispatch({
    selection: { anchor: range.from, head: range.to },
    effects: EditorView.scrollIntoView(range.from, { y: "center" }),
  });
  view.focus();
}

interface Props {
  ref?: Ref<EditorHandle>;
  label: string;
  initialText: string;
  onChange: (text: string) => void;
}

export default function Editor({ ref, label, initialText, onChange }: Props) {
  const host = useRef<HTMLDivElement>(null);
  const view = useRef<EditorView | null>(null);
  const changed = useRef(onChange);
  changed.current = onChange;
  const initial = useRef(initialText);
  const name = useRef(label);

  useEffect(() => {
    if (!host.current) return;
    // Inside a shadow root CodeMirror uses constructed style sheets, which a strict CSP allows.
    // In the document it would insert <style> elements, which need 'unsafe-inline'.
    const root = host.current.shadowRoot ?? host.current.attachShadow({ mode: "open" });
    const editor = new EditorView({
      parent: root,
      root,
      state: EditorState.create({
        doc: initial.current,
        extensions: [
          lineNumbers(),
          lintGutter(),
          history(),
          drawSelection(),
          bracketMatching(),
          highlightActiveLine(),
          highlightActiveLineGutter(),
          // Tab is not bound, so keyboard users can leave the editor with it.
          keymap.of([...defaultKeymap, ...historyKeymap]),
          format.of(formatOf(Text.of(initial.current.split("\n")))),
          detectFormat,
          placeholder(
            "Paste the output of iptables-save, ip6tables-save, nft list ruleset or aws ec2 describe-security-groups, or a policy document.",
          ),
          syntaxHighlighting(highlight),
          ruleNotes,
          theme,
          EditorView.lineWrapping,
          EditorView.contentAttributes.of({ "aria-label": name.current, tabindex: "0" }),
          EditorView.updateListener.of((update) => {
            if (update.docChanged) changed.current(update.state.doc.toString());
          }),
        ],
      }),
    });
    view.current = editor;
    return () => {
      initial.current = editor.state.doc.toString();
      view.current = null;
      editor.destroy();
    };
  }, []);

  useImperativeHandle(ref, () => ({
    getText: () => view.current?.state.doc.toString() ?? initial.current,
    setText(text) {
      const editor = view.current;
      editor?.dispatch({
        changes: { from: 0, to: editor.state.doc.length, insert: text },
        selection: { anchor: 0 },
        scrollIntoView: true,
      });
    },
    revealPointer(pointer) {
      const editor = view.current;
      if (editor) select(editor, locatePointer(editor.state, pointer));
    },
    revealPosition(line, column) {
      const editor = view.current;
      if (!editor) return;
      const target = editor.state.doc.line(Math.min(Math.max(line, 1), editor.state.doc.lines));
      if (column === null) {
        select(editor, target);
        return;
      }
      const from = Math.min(target.from + column - 1, target.to);
      select(editor, { from, to: Math.min(from + 1, target.to) });
    },
    revealRule(id) {
      const editor = view.current;
      if (editor) select(editor, locateById(editor.state, "rules", id));
    },
    markUnused(ids) {
      const editor = view.current;
      if (!editor) return;
      const ranges = locateAll(editor.state, "rules", new Set(ids));
      const note = { text: "never used", warning: true };
      editor.dispatch({ effects: setNotes.of(ranges.map((range) => ({ ...range, ...note }))) });
    },
    markLines(notes) {
      const editor = view.current;
      if (!editor) return;
      const { doc } = editor.state;
      const lines = notes
        .filter(({ line }) => line >= 1 && line <= doc.lines)
        .map(({ line, text, warning }) => {
          const { from, to } = doc.line(line);
          return { from, to, text, warning };
        });
      editor.dispatch({ effects: setNotes.of(lines) });
    },
  }));

  return <div ref={host} className="h-full min-h-0" />;
}
