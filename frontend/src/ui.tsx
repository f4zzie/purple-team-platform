import {
  type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, useEffect, useId, useRef,
  useState,
} from "react";
import { Link } from "react-router-dom";
import type { ApiError } from "./api";
import { count, time } from "./format";
import type { Loaded } from "./hooks";
import type { Origin } from "./types";

export function PageHead({ title, lead, children }: { title: ReactNode; lead?: ReactNode; children?: ReactNode }) {
  return (
    <header className="page-head">
      <div>
        <h1>{title}</h1>
        {lead && <p className="lead">{lead}</p>}
      </div>
      {children && <div className="actions">{children}</div>}
    </header>
  );
}

export function Panel({ title, aside, children, flush }: { title?: ReactNode; aside?: ReactNode; children: ReactNode; flush?: boolean }) {
  return (
    <section className={flush ? "panel flush" : "panel"}>
      {title && (
        <div className="panel-head">
          <h2>{title}</h2>
          {aside}
        </div>
      )}
      {children}
    </section>
  );
}

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & { look?: "primary" | "plain" | "danger" | "quiet"; busy?: boolean };
export function Button({ look = "plain", busy, children, disabled, type = "button", className = "", ...rest }: ButtonProps) {
  return (
    <button {...rest} type={type} className={`btn ${look} ${className}`} disabled={disabled || busy} aria-busy={busy || undefined}>
      {busy && <span className="spin" aria-hidden="true" />}
      {children}
    </button>
  );
}

export function ErrorBox({ error, retry }: { error: ApiError | undefined; retry?: () => void }) {
  if (!error) return null;
  return (
    <div className="error-box" role="alert">
      <div>
        <strong>{error.message}</strong>
        {error.requestId && <small>Request {error.requestId}</small>}
      </div>
      {retry && <Button onClick={retry}>Try again</Button>}
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <strong>{title}</strong>
      {children && <p>{children}</p>}
    </div>
  );
}

/** Shows exactly one of: loading, error, content. */
export function Load<T>({ from, children }: { from: Loaded<T>; children: (data: T) => ReactNode }) {
  if (from.error) return <ErrorBox error={from.error} retry={from.reload} />;
  if (from.data === undefined)
    return (
      <div className="loading" role="status">
        <span className="spin" aria-hidden="true" /> Loading
      </div>
    );
  return (
    <div className={from.loading ? "stale" : undefined} aria-busy={from.loading}>
      {children(from.data)}
    </div>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: (id: string, hintId?: string) => ReactNode }) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children(id, hint ? `${id}-hint` : undefined)}
      {hint && <small id={`${id}-hint`}>{hint}</small>}
    </div>
  );
}

type InputProps = Omit<InputHTMLAttributes<HTMLInputElement>, "onChange" | "value"> & {
  label: string; hint?: ReactNode; value: string; onChange: (value: string) => void;
};
export function Input({ label, hint, onChange, ...rest }: InputProps) {
  return (
    <Field label={label} hint={hint}>
      {(id, hintId) => <input {...rest} id={id} aria-describedby={hintId} onChange={(e) => onChange(e.target.value)} />}
    </Field>
  );
}

type SelectProps = Omit<SelectHTMLAttributes<HTMLSelectElement>, "onChange"> & {
  label: string; hint?: ReactNode; onChange: (value: string) => void; options: readonly (readonly [string, string])[];
};
export function Select({ label, hint, onChange, options, ...rest }: SelectProps) {
  return (
    <Field label={label} hint={hint}>
      {(id, hintId) => (
        <select {...rest} id={id} aria-describedby={hintId} onChange={(e) => onChange(e.target.value)}>
          {options.map(([value, text]) => (
            <option key={value} value={value}>
              {text}
            </option>
          ))}
        </select>
      )}
    </Field>
  );
}

export function Check({ label, hint, checked, onChange, disabled }: {
  label: ReactNode; hint?: ReactNode; checked: boolean; onChange: (checked: boolean) => void; disabled?: boolean;
}) {
  return (
    <label className="check">
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span>
        {label}
        {hint && <small>{hint}</small>}
      </span>
    </label>
  );
}

export function TextArea({ label, hint, value, onChange, rows = 16, code = true, ...rest }: {
  label: string; hint?: ReactNode; value: string; onChange?: (value: string) => void; rows?: number; code?: boolean;
  placeholder?: string; required?: boolean; readOnly?: boolean;
}) {
  return (
    <Field label={label} hint={hint}>
      {(id, hintId) => (
        <textarea {...rest} id={id} aria-describedby={hintId} className={code ? "code" : undefined} rows={rows} value={value}
          spellCheck={!code} readOnly={!onChange} onChange={(e) => onChange?.(e.target.value)} />
      )}
    </Field>
  );
}

/** Typing changes the filter after a short pause. */
export function Search({ label, value, onChange, placeholder }: {
  label: string; value: string; onChange: (value: string) => void; placeholder?: string;
}) {
  const [text, setText] = useState(value);
  useEffect(() => setText(value), [value]);
  useEffect(() => {
    if (text === value) return;
    const timer = setTimeout(() => onChange(text), 300);
    return () => clearTimeout(timer);
  }, [text, value, onChange]);
  return <Input type="search" label={label} value={text} onChange={setText} placeholder={placeholder} maxLength={200} />;
}

export function Dialog({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const dialog = ref.current;
    dialog?.showModal();
    return () => dialog?.close();
  }, []);
  return (
    <dialog ref={ref} aria-labelledby={id} className={wide ? "wide" : undefined}
      onCancel={(e) => { e.preventDefault(); onClose(); }}>
      <div className="dialog-head">
        <h2 id={id}>{title}</h2>
        <Button look="quiet" onClick={onClose} aria-label="Close">✕</Button>
      </div>
      {children}
    </dialog>
  );
}

export function Confirm({ title, children, action, danger, onConfirm, onClose, busy, error }: {
  title: string; children: ReactNode; action: string; danger?: boolean; onConfirm: () => void; onClose: () => void;
  busy: boolean; error?: ApiError;
}) {
  return (
    <Dialog title={title} onClose={onClose}>
      <div className="stack">
        <div>{children}</div>
        <ErrorBox error={error} />
        <div className="actions end">
          <Button onClick={onClose}>Cancel</Button>
          <Button look={danger ? "danger" : "primary"} busy={busy} onClick={onConfirm}>{action}</Button>
        </div>
      </div>
    </Dialog>
  );
}

export function Table({ head, children, label }: { head: ReactNode[]; children: ReactNode; label: string }) {
  return (
    <div className="table-wrap" tabIndex={0} role="region" aria-label={label}>
      <table>
        <thead>
          <tr>{head.map((h, i) => <th key={i} scope="col">{h}</th>)}</tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

export function Pager({ total, limit, offset, onChange }: {
  total: number; limit: number; offset: number; onChange: (offset: number) => void;
}) {
  if (total <= limit && offset === 0) return <p className="pager">{count(total)} in total</p>;
  return (
    <nav className="pager" aria-label="Pages">
      <span>{count(Math.min(offset + 1, total))} to {count(Math.min(offset + limit, total))} of {count(total)}</span>
      <Button disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>Previous</Button>
      <Button disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>Next</Button>
    </nav>
  );
}

export function Tabs({ tabs, active, onChange }: {
  tabs: readonly (readonly [string, ReactNode])[]; active: string; onChange: (id: string) => void;
}) {
  const move = (event: React.KeyboardEvent, index: number) => {
    const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    if (!step) return;
    const next = (index + step + tabs.length) % tabs.length;
    const tab = tabs[next];
    if (!tab) return;
    onChange(tab[0]);
    (event.currentTarget.parentElement?.children[next] as HTMLElement | undefined)?.focus();
  };
  return (
    <div role="tablist" className="tabs">
      {tabs.map(([id, text], i) => (
        <button key={id} type="button" role="tab" aria-selected={id === active} tabIndex={id === active ? 0 : -1}
          onClick={() => onChange(id)} onKeyDown={(e) => move(e, i)}>
          {text}
        </button>
      ))}
    </div>
  );
}

export function Technique({ id, name }: { id: string; name?: string }) {
  return (
    <Link className="technique" to={`/coverage?technique=${id}`}>
      <code>{id}</code>
      {name && <span>{name}</span>}
    </Link>
  );
}

export function OriginTag({ origin }: { origin: Origin }) {
  return <span className={`origin ${origin}`}>{origin === "synthetic" ? "Synthetic data" : "Lab data"}</span>;
}

export function Time({ value }: { value: string | null | undefined }) {
  return value ? <time dateTime={value}>{time(value)}</time> : <span className="muted">-</span>;
}

export function Code({ children, label }: { children: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const copy = () =>
    navigator.clipboard.writeText(children).then(
      () => { setCopied(true); setTimeout(() => setCopied(false), 1500); },
      () => setCopied(false),
    );
  return (
    <div className="code-block">
      {navigator.clipboard && <Button look="quiet" onClick={copy}>{copied ? "Copied" : "Copy"}</Button>}
      <pre tabIndex={0} aria-label={label}>{children}</pre>
    </div>
  );
}

export function Diff({ text }: { text: string }) {
  if (!text) return <Empty title="The versions are identical" />;
  return (
    <pre className="diff" tabIndex={0} aria-label="Difference">
      {text.split("\n").map((line, i) => {
        const kind = /^(\+\+\+|---|@@)/.test(line) ? "meta" : line.startsWith("+") ? "add" : line.startsWith("-") ? "del" : "";
        return <span key={i} className={kind}>{line || " "}{"\n"}</span>;
      })}
    </pre>
  );
}

export function Facts({ items }: { items: (readonly [string, ReactNode] | null | false)[] }) {
  return (
    <dl className="facts">
      {items.map((item) => item && (
        <div key={item[0]}>
          <dt>{item[0]}</dt>
          <dd>{item[1]}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Stat({ label, value, note }: { label: string; value: ReactNode; note?: ReactNode }) {
  return (
    <div className="stat">
      <span>{label}</span>
      <b>{value}</b>
      {note && <small>{note}</small>}
    </div>
  );
}
