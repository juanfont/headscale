# Connecting an Android client

This page describes how a user can use the [official Android Tailscale client](https://tailscale.com/download/android) with headscale.

## Installation

Install the official Tailscale Android client from the [Google Play Store](https://play.google.com/store/apps/details?id=com.tailscale.ipn) or [F-Droid](https://f-droid.org/packages/com.tailscale.ipn/).

## Connect via web authentication

- Open the app and select the settings menu in the upper-right corner
- Tap on `Accounts`
- In the kebab menu icon (three dots) in the upper-right corner select `Use an alternate server`
- Enter your server URL (e.g `https://headscale.example.com`) and follow the instructions
- The client connects automatically as soon as the node registration is complete on headscale. Until then, nothing is
  visible in the server logs.

## Connect using an auth key

- Open the app and select the settings menu in the upper-right corner
- Tap on `Accounts`
- In the kebab menu icon (three dots) in the upper-right corner select `Use an alternate server`
- Enter your server URL (e.g `https://headscale.example.com`). If login prompts open, close it and continue
- Open the settings menu in the upper-right corner
- Tap on `Accounts`
- In the kebab menu icon (three dots) in the upper-right corner select `Use an auth key`
- Enter your [auth key generated from headscale](../../ref/registration.md#auth-key)
- If needed, tap `Connect` on the main screen. You should now be connected to your headscale.

!!! warning "The app does not remember the auth key"

    `Log in` on the main screen and `Reauthenticate` restart the login without the auth key and uses the web
    authentication instead. `Log out` also removes the alternate server: set it again before entering an auth key.
