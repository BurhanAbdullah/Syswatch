# Using SYSWATCH from a phone (Android & iPhone)

## The honest limits first

- **There is no "monitor my whole phone" Android app, and there cannot be one** without rooting the
  device. Since Android 7, the OS sandboxes every app: an ordinary app cannot read other apps'
  processes, network connections, or firewall state. Any product that claims to monitor your entire
  phone from a normal app is misleading you.
- What SYSWATCH gives you on mobile is the **dashboard, installed like an app**, used to watch a
  SYSWATCH agent running on a computer you control.

## 1. Install the dashboard as an app (PWA)

The dashboard is a Progressive Web App: it installs to your home screen with its own icon and opens
full-screen, no app store needed.

**Android (Chrome):** open the dashboard URL, tap the ⋮ menu → **Install app** (or "Add to Home
screen"). **iPhone (Safari):** open the URL, tap **Share** → **Add to Home Screen**.

First you need a URL that reaches a running SYSWATCH agent (next section).

## 2. Reach a SYSWATCH agent from your phone

SYSWATCH binds **loopback only** on purpose — it never exposes itself to the network. So you reach
it over a **secure tunnel**, not by opening a port.

**Option A — view your PC's SYSWATCH from your phone (recommended).**
Run SYSWATCH on your Windows/macOS/Linux computer (as in the install guides). Then forward its port
to your phone over SSH:
- Install an SSH client on the phone (e.g. **Termux** or any SSH app on Android; **Blink/Termius** on iOS).
- Forward the dashboard: `ssh -L 8080:127.0.0.1:8080 you@your-computer`
- On the phone, open `http://127.0.0.1:8080` and install it as a PWA (section 1).
This keeps the dashboard private end-to-end — nothing is exposed to your LAN or the internet.

**Option B — run the agent on the phone itself (Termux, limited).**
In **Termux** on Android you can run the agent:
```
pkg install python git
git clone https://github.com/BurhanAbdullah/Syswatch
cd Syswatch && python syswatch/api/server.py
```
Then open `http://127.0.0.1:8080` in the phone's browser and install the PWA.
**Caveat:** because of the Android sandbox, the agent only sees *its own* process and limited
system data — it is not a full device monitor. This mode is mainly for trying the dashboard, not
for real phone security monitoring.

## 3. What works well on mobile

The dashboard is fully responsive (tested on phone/tablet widths in CI): live CPU/memory/disk,
network interfaces, listening ports, firewall/SSH posture, process lineage, detected attack chains,
and encryption status all render and refresh on a phone screen.

## Summary
Install the **dashboard** as an app on any phone; point it (via a secure SSH tunnel) at a SYSWATCH
agent running on a real computer. A full unrooted-Android device monitor is not technically
possible, and SYSWATCH does not pretend to be one.
