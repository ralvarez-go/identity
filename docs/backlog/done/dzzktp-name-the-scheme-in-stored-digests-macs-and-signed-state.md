---
title: Name the scheme in stored digests, MACs and signed state
priority: p3
section: identity
topics:
    - security
    - post-quantum
---
## Why

`tokenhash.Sum` returns bare hex; signed ceremonies and backup-code HMACs have no defined scheme label. `SecretBox` labels a key version only; its new format belongs to the AAD item.

## Work

Define a scheme label for values that outlive a deploy, reading unlabelled values as the first scheme. Add a count of values still on an old scheme.

## Done when

Old values still verify and a second scheme can be added without a data migration step first.

## Source

identity ADR 0012 (crypto agility and post-quantum adoption, proposed).
