# 0001. Record architecture decisions

- Status: Accepted
- Date: 2026-11-25

## Context

KeyWay is a security product that will live for years, be developed privately first and
possibly opened later, and may be sold to enterprises. Decisions about cryptography,
formats and process must be traceable.

## Decision

We record significant decisions as ADRs in `docs/adr/`, numbered sequentially, using the
template in `0000-template.md`. Accepted ADRs are not edited except for their status line.

## Consequences

- Every PR that makes an expensive-to-reverse choice includes an ADR.
- Reviewers may reject changes that contradict an Accepted ADR without superseding it.
