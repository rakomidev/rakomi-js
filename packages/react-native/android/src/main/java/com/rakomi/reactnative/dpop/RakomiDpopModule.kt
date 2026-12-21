package com.rakomi.reactnative.dpop

import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import kotlin.coroutines.cancellation.CancellationException

/** The `RakomiDpop` Expo module: DPoP proofs signed with a key in Android Keystore. */
class RakomiDpopModule : Module() {
    override fun definition() = ModuleDefinition {
        Name("RakomiDpop")

        AsyncFunction("createDpopProof") { alias: String, htm: String, htu: String, nonce: String?, ath: String? ->
            val checked = checked(alias)
            keystore { DpopProof.create(checked, htm, htu, nonce, ath) }
        }

        AsyncFunction("dpopJktThumbprint") { alias: String ->
            val checked = checked(alias)
            keystore { DpopProof.thumbprint(checked) }
        }

        AsyncFunction("dpopKeyBacking") { alias: String ->
            val checked = checked(alias)
            keystore { DpopKeystore.backing(checked) }
        }

        AsyncFunction("deleteDpopKey") { alias: String ->
            val checked = checked(alias)
            keystore { DpopProof.delete(checked) }
        }
    }

    private fun checked(alias: String): String {
        require(DpopKeystore.isDpopAlias(alias)) { "not a DPoP key alias" }
        return alias
    }

    /**
     * A keystore failure reaches JavaScript as its kind only, never the keystore's message.
     * A cancellation is not a keystore failure: it goes up unchanged, so the call ends as
     * cancelled. (An IllegalArgumentException here comes only from decoding the signature the
     * keystore returned, a keystore failure; the arguments are checked before this block.)
     */
    private inline fun <T> keystore(body: () -> T): T =
        try {
            body()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw CodedException("keystore_error", "keystore error: ${e.javaClass.simpleName}", null)
        }
}
