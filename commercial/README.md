# SYSWATCH commercial licensing

This folder holds the licensing model prepared for commercialisation. Nothing
here is active yet. Your root `LICENSE` is still MIT. Read this, decide, then
apply it when you are ready.

## Why move off MIT

MIT lets anyone take SYSWATCH, close the source, rebrand it, and sell it as
their own, and owe you nothing. You cannot build a business on that and also
protect it. You asked for three things at once: open for people to use, a
product you commercialise, and protection from copying. MIT gives you the
first and blocks the other two.

## The model: Business Source License 1.1

BSL keeps the source public and free for people to read and run, so SYSWATCH
stays open for people to use. It bars anyone from reselling it or offering it
as a competing hosted service, which is the protection MIT lacks. Each version
converts to Apache 2.0 four years after its release, so the community gets a
true open-source version on a clear timeline. Sentry, CockroachDB, and
HashiCorp built real businesses on this pattern.

The filled-in license sits in `LICENSE-BSL-1.1.txt`. The key terms:

- Anyone may read, modify, and self-host SYSWATCH to protect their own
  systems, including inside a company, at no charge.
- Offering SYSWATCH as a hosted or managed service, reselling it, or shipping a
  competing product requires a commercial license from you.
- Four years after each version ships, that version becomes Apache 2.0.

## How to apply it

When you decide to switch:

1. Replace the root `LICENSE` with `commercial/LICENSE-BSL-1.1.txt`.
2. Update the `LICENSE` section in `README.md` to name BSL 1.1 and link the
   file.
3. Update the `Copyright` line in packaging and headers if you want your own
   name rather than "SYSWATCH PRO".

Keep a tag or note of the first public release date of each version. The
four-year conversion clock runs from that date per version.

## One thing you must set up before taking contributions

You can relicense SYSWATCH today because you wrote it, so you hold the
copyright. The moment you merge someone else's pull request, they hold the
copyright on their part, and you lose the clean right to relicense or sell the
whole. Protect that right before it becomes a problem.

Add a Developer Certificate of Origin sign-off requirement, or a lightweight
Contributor License Agreement, so contributors grant you the rights you need.
A DCO is the lighter option and is enough for most solo-run projects. Set it up
before the first outside contribution, not after.

## Editions and the license-key system

The hardening layer ships a signed offline license-key system (see
`docs/hardening.md`). It fits this model directly:

- Community edition: no key, runs free, matches the BSL self-host grant.
- Pro and Enterprise editions: a signed key unlocks paid features.

You issue keys with `hardening/license_tool.py`. Decide which features belong
to which edition by editing `COMMUNITY_FEATURES` and `PAID_FEATURES` in
`syswatch/licensing/license.py`.
