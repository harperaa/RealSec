/** Same output as OopsSec's lib/format formatDateTime. */
export function formatDateTime(value: string | number): string {
  return new Date(value).toLocaleString();
}
