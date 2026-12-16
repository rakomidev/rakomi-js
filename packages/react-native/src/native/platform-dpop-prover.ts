
import { createNativeDpopProver } from './dpop-prover.js';
import type { DpopProver } from './types.js';

/** Every key the module creates lives under an alias with this prefix; it refuses any other alias. */
export const DPOP_KEY_ALIAS_PREFIX = 'com.rakomi.dpop.';

/**
 * Where the DPoP key is kept, read from the key itself.
 * - `strongBox`: Android StrongBox (a separate secure chip).
 * - `trustedEnvironment`: the Android keystore's trusted execution environment, also where StrongBox
 *   refused the key.
 * - `secureHardware`: secure hardware Android does not name (before Android 12, or an unknown secure level).
 * - `software`: an Android keystore without secure hardware (some emulators).
 * - `secureEnclave`: the iOS Secure Enclave.
 * - `keychain`: an iOS Keychain key, where there is no Secure Enclave (the iOS Simulator).
 * - `unknown`: a level the platform reports that this version does not know.
 *
 * @public
 */
export type DpopKeyBacking =
  | 'strongBox'
  | 'trustedEnvironment'
  | 'secureHardware'
  | 'software'
  | 'secureEnclave'
  | 'keychain'
  | 'unknown';

const KEY_BACKINGS: ReadonlySet<string> = new Set<DpopKeyBacking>([
  'strongBox',
  'trustedEnvironment',
  'secureHardware',
  'software',
  'secureEnclave',
  'keychain',
  'unknown',
]);

/** The `RakomiDpop` native module: the same calls as `NativeDpopModuleSpec`, each naming the key alias. */
export interface RakomiDpopNativeModule {
  createDpopProof(alias: string, htm: string, htu: string, nonce: string | null, ath: string | null): Promise<string>;
  dpopJktThumbprint(alias: string): Promise<string>;
  /** Where the key under `alias` is kept; null when there is no key. */
  dpopKeyBacking(alias: string): Promise<string | null>;
  deleteDpopKey(alias: string): Promise<void>;
}

/**
 * The prover {@link createPlatformDpopProver} returns: a {@link DpopProver} that also tells where its key is kept.
 *
 * @public
 */
export interface PlatformDpopProver extends DpopProver {
  /**
   * Where this tenant's key is kept, read from the key itself; null while there is no key (before the first proof
   * or thumbprint, and after the SDK deleted it). An app that needs hardware-held keys checks this value: on
   * Android a key goes to the trusted environment when the device has no StrongBox or StrongBox refuses it. It is
   * the device's own report, not an attestation: a server cannot rely on it; use key attestation for that.
   */
  keyBacking(): Promise<DpopKeyBacking | null>;
}

export interface CreatePlatformDpopProverOptions {
  /**
   * The tenant the key belongs to: the same value as the provider's tenant (its `tenantId`, or the
   * publishable key when no tenant id is set). One key per tenant.
   */
  tenantId: string;
  /** For tests: the native module to use instead of the linked `RakomiDpop`. */
  module?: RakomiDpopNativeModule;
}

async function linkedModule(): Promise<RakomiDpopNativeModule> {
  let expo: any;
  try {
    expo = await import('expo');
  } catch {
    expo = null;
  }
  const mod = expo?.requireOptionalNativeModule?.('RakomiDpop') as RakomiDpopNativeModule | null | undefined;
  if (!mod) {
    throw new Error(
      '@rakomi/react-native: the RakomiDpop native module is not in this build. It needs a development or ' +
        'release build with Expo modules (not Expo Go); in a bare React Native app install Expo modules first.',
    );
  }
  return mod;
}

/**
 * A {@link DpopProver} whose key lives in the platform keystore (Android Keystore, iOS Secure Enclave).
 * The key is kept per tenant across app restarts until the SDK deletes it, cannot be exported, and stays
 * on the device (not in backups).
 *
 * Pass it as `dpopProver` of your `nativeAdapter`. Where the native module is missing (Expo Go, web),
 * every call fails and the SDK reports `dpop_prover_unavailable`; it never sends a request without the
 * proof instead.
 *
 * @public
 */
export function createPlatformDpopProver(options: CreatePlatformDpopProverOptions): PlatformDpopProver {
  if (typeof options.tenantId !== 'string' || options.tenantId.length === 0) {
    throw new TypeError('@rakomi/react-native: createPlatformDpopProver needs a tenantId');
  }
  const alias = `${DPOP_KEY_ALIAS_PREFIX}${options.tenantId}`;
  const native = (): Promise<RakomiDpopNativeModule> =>
    options.module ? Promise.resolve(options.module) : linkedModule();
  const prover = createNativeDpopProver({
    module: {
      createDpopProof: async (htm, htu, nonce, ath) => (await native()).createDpopProof(alias, htm, htu, nonce, ath),
      dpopJktThumbprint: async () => (await native()).dpopJktThumbprint(alias),
      deleteDpopKey: async () => (await native()).deleteDpopKey(alias),
    },
  });
  return {
    ...prover,
    keyBacking: async () => {
      const backing = await (await native()).dpopKeyBacking(alias);
      if (backing === null || backing === undefined) return null;
      return KEY_BACKINGS.has(backing) ? (backing as DpopKeyBacking) : 'unknown';
    },
  };
}
