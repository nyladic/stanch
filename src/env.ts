// The one place environment variables are read. Everything else asks for a named value or a copy.

/** The value of one variable, or undefined when it is not set. */
export const readEnv = (name: string): string | undefined => process.env[name];

/** Every variable that is set, as a plain object a child process can be given. */
export function copyEnv(): Record<string, string> {
  return Object.fromEntries(Object.entries(process.env).flatMap(([key, value]): [string, string][] => (value === undefined ? [] : [[key, value]])));
}
