// The one error type. Library code throws it; only bin/ turns it into printed text and an exit code.

export const ERROR_CODES = {
  invalidInput: 'invalid_input',
  stateUnreadable: 'state_unreadable',
  stateTooNew: 'state_too_new',
  storeLocked: 'store_locked',
  storeClosed: 'store_closed',
  unknownFinding: 'unknown_finding',
  illegalTransition: 'illegal_transition',
  fixRefused: 'fix_refused',
  notImplemented: 'not_implemented',
} as const;

export type ErrorCode = (typeof ERROR_CODES)[keyof typeof ERROR_CODES];

export class StanchError extends Error {
  readonly code: ErrorCode;
  readonly hint: string | undefined;

  /** `message` says what happened. `hint` says what to do next, when the message alone does not. */
  constructor(code: ErrorCode, message: string, hint?: string) {
    super(message);
    this.name = 'StanchError';
    this.code = code;
    this.hint = hint;
  }
}

/** The text a user sees: the message, then the hint when there is one. Never a stack trace. */
export function describeError(error: unknown): string {
  if (error instanceof StanchError) return error.hint === undefined ? error.message : `${error.message} ${error.hint}`;
  return error instanceof Error ? error.message : 'Something went wrong. Run the command again.';
}
