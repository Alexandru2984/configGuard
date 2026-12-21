import { useRef } from "react";

interface Props {
  /** Names the document for screen readers when a page has more than one. */
  label?: string;
  maxBytes: number;
  onOpen: (text: string) => void;
  onError: (message: string) => void;
}

/** Reads a text file in the browser. */
export function OpenFile({ label = "Policy file", maxBytes, onOpen, onError }: Props) {
  const input = useRef<HTMLInputElement>(null);

  async function open(file: File | undefined) {
    if (!file) return;
    if (file.size > maxBytes) {
      onError(`${file.name} is larger than ${maxBytes / 1024} KiB.`);
      return;
    }
    try {
      const bytes = await file.arrayBuffer();
      onOpen(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch {
      onError(`${file.name} is not a UTF-8 text file.`);
    }
  }

  return (
    <>
      <input
        ref={input}
        type="file"
        accept=".json,.rules,.txt,.v4,application/json,text/plain"
        className="hidden"
        aria-label={label}
        onChange={(e) => {
          void open(e.target.files?.[0]);
          e.target.value = "";
        }}
      />
      <button type="button" className="button" onClick={() => input.current?.click()}>
        Open file
      </button>
    </>
  );
}
