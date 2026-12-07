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
const BROKER_TOKEN_FILENAME = 'broker.token';
export const BROKER_TOKEN_ENV = 'SCOPECHAIN_BROKER_TOKEN' as const;

export interface BrokerTokenInfo {
  token: string;
  tokenPath: string;
  source: 'env' | 'file';
}

/**
 * Computes a stable SHA-256 hex fingerprint over the SPKI DER public key bytes.
 */
export function getPublicKeyFingerprint(publicKey: crypto.KeyObject): string {
  const der = publicKey.export({ format: 'der', type: 'spki' });
  return sha256Hex(der);
}

/**
 * Loads an existing Ed25519 keypair from `keysDir` and fails closed if either
 * the private or public key file is missing (never generates new keys).
 */
export function loadExistingEd25519KeyPair(keysDir: string): Ed25519KeyPair {
  const resolvedDir = path.resolve(expandHomePath(keysDir));
  const privateKeyPath = path.join(resolvedDir, PRIVATE_KEY_FILENAME);
  const publicKeyPath = path.join(resolvedDir, PUBLIC_KEY_FILENAME);

  if (!fs.existsSync(privateKeyPath)) {
    throw new Error(`Ed25519 private key not found at ${privateKeyPath}`);
  }
  if (!fs.existsSync(publicKeyPath)) {
    throw new Error(`Ed25519 public key not found at ${publicKeyPath}`);
  }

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
    return loadExistingEd25519KeyPair(resolvedDir);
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

/**
 * Loads the localhost HITL broker bearer token from `SCOPECHAIN_BROKER_TOKEN`
 * or `<keysDir>/broker.token` (generating a 32-byte hex token with mode `0600`
 * if neither exists).
 */
export function loadOrGenerateBrokerToken(keysDir: string): BrokerTokenInfo {
  const resolvedDir = path.resolve(expandHomePath(keysDir));
  const tokenPath = path.join(resolvedDir, BROKER_TOKEN_FILENAME);

  const envToken = process.env[BROKER_TOKEN_ENV]?.trim();
  if (envToken) {
    return { token: envToken, tokenPath, source: 'env' };
  }

  fs.mkdirSync(resolvedDir, { recursive: true, mode: 0o700 });

  if (fs.existsSync(tokenPath)) {
    const existing = fs.readFileSync(tokenPath, 'utf8').trim();
    if (!existing) {
      throw new Error(`Broker token file at ${tokenPath} is empty`);
    }
    return { token: existing, tokenPath, source: 'file' };
  }

  const generated = crypto.randomBytes(32).toString('hex');
  try {
    fs.writeFileSync(tokenPath, `${generated}\n`, { mode: 0o600, flag: 'wx' });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') {
      const existing = fs.readFileSync(tokenPath, 'utf8').trim();
      if (existing) {
        return { token: existing, tokenPath, source: 'file' };
      }
    }
    throw err;
  }

  try {
    fs.chmodSync(tokenPath, 0o600);
  } catch {
    // Ignore on non-POSIX filesystems
  }

  return { token: generated, tokenPath, source: 'file' };
}

/**
 * Loads an existing broker bearer token from `SCOPECHAIN_BROKER_TOKEN` or
 * `<keysDir>/broker.token` without creating a new file. Returns `null` if absent.
 */
export function loadExistingBrokerToken(keysDir: string): string | null {
  const envToken = process.env[BROKER_TOKEN_ENV]?.trim();
  if (envToken) {
    return envToken;
  }

  const resolvedDir = path.resolve(expandHomePath(keysDir));
  const tokenPath = path.join(resolvedDir, BROKER_TOKEN_FILENAME);
  if (!fs.existsSync(tokenPath)) {
    return null;
  }

  const existing = fs.readFileSync(tokenPath, 'utf8').trim();
  return existing.length > 0 ? existing : null;
}
