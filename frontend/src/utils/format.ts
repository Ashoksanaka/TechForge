export function displayEnum(value: string | null | undefined): string {
  if (value == null || value === "") {
    return "—";
  }
  if (value.toLowerCase() === "unknown") {
    return "UNKNOWN";
  }
  return value;
}

export function isUnknown(value: string | null | undefined): boolean {
  return (value ?? "").toLowerCase() === "unknown";
}

export function formatPercent(value: number | null | undefined): string {
  if (value == null) {
    return "—";
  }
  return `${(value * 100).toFixed(1)}%`;
}

export function formatTestStatus(status: string): string {
  if (status.toLowerCase() === "not_run") {
    return "NOT RUN";
  }
  return status.replaceAll("_", " ").toUpperCase();
}

export function formatLocation(
  location: { line_start: number | null; line_end: number | null; column_start: number | null; column_end: number | null } | null,
): string {
  if (!location) {
    return "—";
  }
  const start = location.line_start != null ? `L${location.line_start}` : "";
  const end = location.line_end != null && location.line_end !== location.line_start ? `–L${location.line_end}` : "";
  return start ? `${start}${end}` : "—";
}
