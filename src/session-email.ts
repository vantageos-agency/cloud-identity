/**
 * The one reading of a verified identity's e-mail claim and its verification
 * marks. Internal: not exported from the package.
 */

export type EmailVerification = "verified" | "refused" | "unstated";

export function trimmedOrNull(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed === "" ? null : trimmed;
}

/**
 * The marks are `emailVerified` (what Convex gives) and `email_verified` (the
 * raw claim); null or undefined counts as absent. Any present mark that is not
 * exactly `true` gives `refused` and a null e-mail.
 */
export function readSessionEmail(identity: Record<string, unknown> | null | undefined): {
  email: string | null;
  emailVerification: EmailVerification;
} {
  const marks = [identity?.emailVerified, identity?.email_verified].filter(
    (mark) => mark !== null && mark !== undefined,
  );
  const emailVerification =
    marks.length === 0 ? "unstated" : marks.every((mark) => mark === true) ? "verified" : "refused";
  return {
    email: emailVerification === "refused" ? null : trimmedOrNull(identity?.email),
    emailVerification,
  };
}
