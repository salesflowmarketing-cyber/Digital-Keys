package app.digitalkeys

import android.app.Application

/**
 * Digital Keys (Android) application.
 *
 * Deliberately NO unlocked-vault state lives here. The app holds no
 * long-lived session, no cached passphrase, nothing that survives a single
 * approved use. Every unlock is: prompt -> unwrap -> use -> drop.
 *
 * See docs/ANDROID_PLAN.md: "No long-lived unlock session. Every fill
 * re-authenticates." and "No background service holding an unlocked vault
 * between fills."
 */
class DigitalKeysApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // Nothing to initialise globally. Per-use work happens in
        // ApproveActivity / VaultAutofillService.
    }
}
