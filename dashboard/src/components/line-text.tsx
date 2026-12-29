import { lineParts } from "@/lib/api/command-lines";

// SPEC-041 §Operational §6: the text of a command line, which its author chose. It is written as text
// and nothing is made of it: no element, link, class or colour. `bdo` lays it out from left to right
// in the order of its characters, whatever they are; it wraps anywhere and is never cut; and each
// character that a reader would not see, or would take for a space, stands as its code in a mark that
// typed text cannot have.

export function LineText({ line }: { line: string }) {
  return (
    <figure aria-label="Command line" className="m-0 w-full">
      <pre
        translate="no"
        className="cg-data whitespace-pre-wrap break-all rounded border border-line bg-sunken p-2 text-[12px]"
      >
        <bdo dir="ltr">
          {lineParts(line).map(({ at, text, coded }) =>
            coded ? (
              <span
                key={at}
                data-testid="character-code"
                className="mx-px whitespace-nowrap rounded-[3px] border border-line-strong bg-raised px-1 text-[10px] font-semibold text-ink-muted"
              >
                {text}
              </span>
            ) : (
              text
            ),
          )}
        </bdo>
      </pre>
    </figure>
  );
}
