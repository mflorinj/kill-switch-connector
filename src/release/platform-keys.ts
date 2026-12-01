/**
 * The control plane's public keys, built into each connector release (PROTOCOL.md §9.1).
 *
 * They are part of the published source on purpose: the control plane cannot hand an installation
 * a key of its own choosing, and adding or rotating a key takes a public release that anyone can
 * review. Base64url SubjectPublicKeyInfo DER, P-256.
 *
 * A key here lets the control plane alone raise a level up to the organisation's own
 * KS_PLATFORM_MAX_LEVEL (default 1). It can never lower or release anything (§5).
 */
export const PLATFORM_KEYS: readonly string[] = [
  // kill-switch.com control plane, key 1 (Key Vault EC-HSM, North Europe). Created 1 Dec 2026.
  // kid -tFC7TfVtsVNP4kefxHo7b, fingerprint 7LIU-F3JX-2W3M.
  'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8slRYgemNJH50EgCNazKzsjV7_InPkGf6IVvKRb0l98O4GwpdqAkb1BUtSGhgg9vFBUbyJ9LxyRyT8FGmHMocA',
];
