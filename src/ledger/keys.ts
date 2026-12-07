/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { sha256Hex } from '../crypto/jcs.js';
import { expandHomePath } from '../policy/schema.js';

export interface Ed25519KeyPair {
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  privateKeyPath: string;
  publicKeyPath: string;
  publicKeyFingerprint: string;
}

const PRIVATE_KEY_FILENAME = 'ed25519_private.pem';
const PUBLIC_KEY_FILENAME = 'ed25519_public.pem';

/**
 * Computes a stable SHA-256 hex fingerprint over the SPKI DER public key bytes.
 */
export function getPublicKeyFingerprint(publicKey: crypto.KeyObject): string {
  const der = publicKey.export({ format: 'der', type: 'spki' });
  return sha256Hex(der);
}

/**
 * Loads an existing Ed25519 keypair from `keysDir`, or generates and persists
 * a new keypair with restrictive filesystem permissions (`0o700` dir, `0o600` private key).
 */
export function loadOrGenerateEd25519KeyPair(keysDir: string): Ed25519KeyPair {
  const resolvedDir = path.resolve(expandHomePath(keysDir));
  fs.mkdirSync(resolvedDir, { recursive: true, mode: 0o700 });

  const privateKeyPath = path.join(resolvedDir, PRIVATE_KEY_FILENAME);
  const publicKeyPath = path.join(resolvedDir, PUBLIC_KEY_FILENAME);

  const hasPrivate = fs.existsSync(privateKeyPath);
  const hasPublic = fs.existsSync(publicKeyPath);

  if (hasPrivate && hasPublic) {
    const privatePem = fs.readFileSync(privateKeyPath, 'utf8');
    const publicPem = fs.readFileSync(publicKeyPath, 'utf8');
    const privateKey = crypto.createPrivateKey(privatePem);
    const publicKey = crypto.createPublicKey(publicPem);

    if (
      privateKey.asymmetricKeyType !== 'ed25519' ||
      publicKey.asymmetricKeyType !== 'ed25519'
    ) {
      throw new Error(`Expected Ed25519 keys in ${resolvedDir}`);
    }

    return {
      privateKey,
      publicKey,
      privateKeyPath,
      publicKeyPath,
      publicKeyFingerprint: getPublicKeyFingerprint(publicKey),
    };
  }

  if (hasPrivate !== hasPublic) {
    throw new Error(
      `Incomplete Ed25519 keypair in ${resolvedDir}: expected both ${PRIVATE_KEY_FILENAME} and ${PUBLIC_KEY_FILENAME}`,
    );
  }

  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const privatePem = privateKey.export({ format: 'pem', type: 'pkcs8' });
  const publicPem = publicKey.export({ format: 'pem', type: 'spki' });

  fs.writeFileSync(privateKeyPath, privatePem, { mode: 0o600, flag: 'wx' });
  fs.writeFileSync(publicKeyPath, publicPem, { mode: 0o644, flag: 'wx' });

  try {
    fs.chmodSync(privateKeyPath, 0o600);
  } catch {
    // Ignore on non-POSIX filesystems
  }

  return {
    privateKey,
    publicKey,
    privateKeyPath,
    publicKeyPath,
    publicKeyFingerprint: getPublicKeyFingerprint(publicKey),
  };
}

/**
 * Loads only the public Ed25519 key for offline verification (`scopechain verify-ledger`).
 */
export function loadEd25519PublicKey(keysDir: string): {
  publicKey: crypto.KeyObject;
  publicKeyPath: string;
  publicKeyFingerprint: string;
} {
  const resolvedDir = path.resolve(expandHomePath(keysDir));
  const publicKeyPath = path.join(resolvedDir, PUBLIC_KEY_FILENAME);

  if (!fs.existsSync(publicKeyPath)) {
    throw new Error(`Ed25519 public key not found at ${publicKeyPath}`);
  }

  const publicPem = fs.readFileSync(publicKeyPath, 'utf8');
  const publicKey = crypto.createPublicKey(publicPem);
  if (publicKey.asymmetricKeyType !== 'ed25519') {
    throw new Error(`Key at ${publicKeyPath} is not an Ed25519 public key`);
  }

  return {
    publicKey,
    publicKeyPath,
    publicKeyFingerprint: getPublicKeyFingerprint(publicKey),
  };
}
