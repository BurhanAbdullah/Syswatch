# Contributing to SYSWATCH PRO

Thank you for contributing.

SYSWATCH PRO is a modular security monitoring framework designed to detect
system anomalies, suspicious behavior, and potential intrusions.

## Development Guidelines

- Keep modules small and focused
- Follow Bash best practices
- Ensure scripts run without root unless required
- Avoid destructive commands

## Module Development

New modules should be placed inside:

modules/

Modules must:

- be executable
- not break existing scans
- return clear output
- log alerts where necessary

Example module structure:

modules/example_scan.sh

## Reporting Issues

Please open an issue if you discover:

- bugs
- false positives
- detection improvements
- performance issues

## Licensing and contribution rights

SYSWATCH versions expressly distributed under the root LICENSE from 1.0.0 use
the Business Source License 1.1. Before accepting external contributions into
those releases, the project must publish and obtain an appropriate Contributor
License Agreement (CLA) reviewed for the intended relicensing model. A DCO
sign-off alone does not grant the project copyright ownership or all rights
needed for relicensing. Until the CLA process is approved and published,
external code contributions should not be merged into BSL-licensed releases.
Issue reports and non-code feedback remain welcome.

## Pull Requests

Pull requests should include:

- clear description
- tested functionality
- minimal changes per PR
