/**
 * The control plane's public keys, built into each connector release (PROTOCOL.md §9.1).
 *
 * They are part of the published source on purpose: the control plane cannot hand an installation
 * a key of its own choosing, and adding or rotating a key takes a public release that anyone can
 * review. Base64url SubjectPublicKeyInfo DER, P-256.
 *
 * Empty until the control plane exists. Until then only controller-signed commands are accepted.
 */
export const PLATFORM_KEYS: readonly string[] = [];
