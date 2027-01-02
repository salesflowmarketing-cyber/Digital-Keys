# Digital Keys — release shrinker rules.
# The app uses only framework APIs plus androidx.biometric / androidx.security;
# neither is reflected on, so nothing needs keeping. R8's default rules cover
# the org.json stubs and the autofill framework callbacks (kept via manifest).

# Keep the autofill service + activities referenced from the manifest only.
-keep class app.digitalkeys.autofill.VaultAutofillService { *; }
-keep class app.digitalkeys.autofill.ApproveActivity { *; }
-keep class app.digitalkeys.MainActivity { *; }
