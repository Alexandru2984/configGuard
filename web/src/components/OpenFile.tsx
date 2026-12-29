import { useEffect, useRef } from "react";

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
  const reading = useRef(0);
  useEffect(
    () => () => {
      reading.current++;
    },
    [],
  );

  async function open(file: File | undefined) {
    if (!file) return;
    const request = ++reading.current;
    if (file.size > maxBytes) {
      onError(`${file.name} is larger than ${maxBytes / 1024} KiB.`);
      return;
    }
    try {
      const bytes = await file.arrayBuffer();
      if (request === reading.current)
        onOpen(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch {
      if (request === reading.current) onError(`${file.name} is not a UTF-8 text file.`);
    }
  }

  return (
    <>
      <input
        ref={input}
        type="file"
        accept=".json,.rules,.nft,.conf,.txt,.v4,.v6,application/json,text/plain"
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
