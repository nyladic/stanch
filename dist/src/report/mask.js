// Spec R6. Producers mask first; this is the final sweep over everything the report writes. The matcher itself is
// src/secret.js, shared with the scan sweep and the pre-commit staged check.
import { maskSecrets, secretLabels, maskValue } from '../secret.js';
export { maskValue };
export const maskEvidence = (text) => maskSecrets(text);
/** What looks like a credential in text, as readable labels (never the value). Used before anything is committed. */
export const credentialHits = (text) => secretLabels(text);
