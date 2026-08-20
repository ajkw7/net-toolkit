---
name: Feature request
about: Propose new functionality or an extension to an existing crate
title: ""
labels: enhancement
---

**Crate:** (`net_sniffer`, `net_ssh_guard`, `net_wireless`, `net_rf_mapper`,
`net_rns_file_transfer`, `rns_bridge`, or new)

**What's missing / what would this let you do:**

**Proposed approach:**
If this is a wireless mode, driver, or protocol dissector: is this real
protocol logic or a real host-driver binding, or does it need hardware
this crate can't assume the user has? See `net_wireless`'s README for how
this workspace draws that line — a documented extension point (a trait
with an honest `Unavailable`-style default) is fine; a stub that *looks*
functional is not.

**Alternatives considered:**
