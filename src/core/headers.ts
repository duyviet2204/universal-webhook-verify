import type { HeaderInput } from "./types.js";

function isWebHeaders(headers: HeaderInput): headers is Headers {
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    return true;
  }
  return (
    typeof headers === "object" &&
    headers !== null &&
    "get" in headers &&
    typeof headers.get === "function" &&
    "has" in headers &&
    typeof headers.has === "function"
  );
}

/**
 * Performs a case-insensitive header lookup across Fetch `Headers` instances and plain header objects.
 * When a plain object header value is a `string[]`, returns the first element.
 */
export function getHeader(
  headers: HeaderInput,
  name: string,
): string | undefined {
  if (name.length === 0) {
    return undefined;
  }

  if (isWebHeaders(headers)) {
    try {
      const value = headers.get(name);
      return value === null ? undefined : value;
    } catch {
      return undefined;
    }
  }

  const target = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === target) {
      const resolved = Array.isArray(value) ? value[0] : value;
      if (resolved !== undefined) {
        return resolved;
      }
    }
  }

  return undefined;
}
