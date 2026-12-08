/**
 * Highest PBKDF2 round count a legacy (iocane v1/v2) payload may ask for.
 * Buttercup never wrote more than a few hundred thousand; a tampered file or
 * stored record asking for billions would otherwise hang the app on unlock.
 */
export const DERIVED_KEY_ITERATIONS_MAX = 10000000;

export function assertDerivationRounds(rounds: unknown): void {
    if (
        typeof rounds !== "number" ||
        !Number.isInteger(rounds) ||
        rounds < 1 ||
        rounds > DERIVED_KEY_ITERATIONS_MAX
    ) {
        throw new Error(`Invalid PBKDF2 round count: ${rounds}`);
    }
}
