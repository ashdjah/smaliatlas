# F-Droid metadata

SmaliAtlas is currently distributed as a GitHub release APK. `metadata/com.smaliatlas.app.yml` is a ready template for the F-Droid data repository (`fdroiddata`); copy it to `metadata/com.smaliatlas.app.yml` in that repository when submitting the app.

- `AntiFeatures: NonFreeNet` is declared because the optional launch-time update check uses the GitHub Releases API, a non-free network service.
- The launch check is on by default and can be turned off under Settings → Updates (`checkUpdatesOnLaunch`). The description states: "Optionally checks GitHub Releases for updates on launch. Can be disabled in settings."
- The update check sends no file or device data. The manual menu check, release-notes refresh and in-app APK update download remain user-initiated.
- No separate F-Droid product flavor exists: the manual check and the in-app updater are present in every build. The in-app updater only accepts the repository's release APK signed with the pinned update certificate.
