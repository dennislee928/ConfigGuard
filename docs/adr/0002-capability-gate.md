# ADR-0002: Capability-based execution

- Status: accepted
- Date: 2026-12-01

## Context
The same engine runs in an IDE background process, interactive CLI sessions,
and CI. Side effects (writes, network, remote secret writes, credential
rotation) must be impossible unless explicitly authorized for that context.

## Decision
`configguard-core::capabilities::CapabilityGate` holds the capabilities granted
for a run, derived from a `Profile` plus explicit grants. Every adapter calls
`gate.require(cap)` immediately before performing I/O. `--offline` revokes all
network capabilities. `RotateLiveCredential` is never part of any profile.

## Consequences
- A UI bug cannot cause a side effect: the adapter refuses.
- Tests assert profile grants (see `capabilities.rs` tests).
