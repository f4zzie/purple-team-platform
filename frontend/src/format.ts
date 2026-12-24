export function time(value: string | null | undefined): string {
  if (!value) return "-";
  return `${new Date(value).toISOString().slice(0, 19).replace("T", " ")}Z`;
}

export function clock(value: string): string {
  return new Date(value).toISOString().slice(11, 23);
}

export function seconds(value: number | null | undefined): string {
  if (value === null || value === undefined) return "-";
  const size = Math.abs(value);
  if (size < 100) return `${value.toFixed(1)} s`;
  if (size < 7200) return `${(value / 60).toFixed(size < 600 ? 1 : 0)} min`;
  return `${(value / 3600).toFixed(1)} h`;
}

export function percent(value: number | null | undefined): string {
  return value === null || value === undefined ? "-" : `${Math.round(value * 100)}%`;
}

export function count(value: number): string {
  return value.toLocaleString("en-US");
}

/** "MISSED_NO_RULE" and "feed_silent" become words. */
export function words(value: string): string {
  const text = value.replaceAll("_", " ").toLowerCase();
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${count(n)} ${n === 1 ? one : many}`;
}

export function show(value: unknown): string {
  if (value === null || value === undefined) return "(none)";
  return typeof value === "string" ? value : JSON.stringify(value);
}

/** Server time is UTC; a datetime-local input is local time. */
export function localToIso(value: string): string {
  return new Date(value).toISOString();
}

export function isoToLocal(date: Date): string {
  const shifted = new Date(date.getTime() - date.getTimezoneOffset() * 60_000);
  return shifted.toISOString().slice(0, 16);
}
