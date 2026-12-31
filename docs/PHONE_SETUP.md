# Scanning with a phone
Phone cameras only work on HTTPS pages (or on `localhost`), so pick one of these.

**A. Same Wi-Fi, quickest.** Run `python run_demo.py --lan` and open the printed `https://...` address on the phone.
The certificate is self-made, so the browser shows a warning you have to accept. Scanning works, but most browsers
will not save the app for airplane mode with such a certificate. Use only on a Wi-Fi you trust: everyone on it can
open the demo, attack buttons included.

**B. Real offline demo.** Host the `web/` folder on any HTTPS site, for example GitHub Pages (repo Settings → Pages →
deploy from `main`; then open `.../SaKSI/web/verify.html`). Open it once online, scan **Trusted keys** from the
console's Keys tab, then turn on airplane mode and scan records.

**Airplane mode without hosting:** open the verifier in Chrome on the laptop at `http://127.0.0.1:8000/verify.html` once, turn
Wi-Fi off, and reload. It still opens and checks records.

**No phone?** `http://127.0.0.1:8000/verify.html` on the laptop can use the webcam or a screenshot of the QR.

After `run_demo.py --reset` the keys are new: the phone warns about it, and you scan or accept the new keys.
The QR is dense. Print it about 9 cm wide, or show it large on a screen, and hold the phone steady.
