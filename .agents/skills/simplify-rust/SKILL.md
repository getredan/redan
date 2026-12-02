---
name: simplify-rust
description: Review or refactor redan's Rust code for simpler architecture, clearer flow and testable APIs, without changing behaviour. Use when asked to simplify, clean up or review the structure of a module, a diff or the whole crate.
---

# Simplifying redan's Rust code

The goal is code that's easier to reason about: one obvious path through each
flow, modules that each own one job, and APIs you can test without booting a
VM. Behaviour stays the same. Every refusal, error message and audit event a
user or test can observe is part of the behaviour.

This builds on Sentry's
[code-simplifier](https://github.com/getsentry/skills/blob/main/skills/code-simplifier/SKILL.md),
Microsoft's [Pragmatic Rust Guidelines](https://microsoft.github.io/rust-guidelines/agents/all.txt)
(the `M-` names), the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/checklist.html)
(the `C-` names) and Pascal Hertleif's
[Elegant Library APIs in Rust](https://deterministic.space/elegant-apis-in-rust.html).
Where they disagree with `CLAUDE.md`, `CLAUDE.md` wins. The places where that
happens are listed at the end.

## What to look for

### Architecture

- **Hard to test means the API is wrong.** When a function can only be tested
  through a VM, a real terminal or the process environment, split the decision
  from the I/O: a pure function that takes plain values (`&[u8]`, `&str`,
  `&Path`, a parsed config) and returns a decision, and a thin shell that does
  the I/O. The proxy's checks are the model: `screen` takes the request
  bytes and returns the first refusal, and `tls_connection_thread` only acts
  on it.
- **One direction of dependencies.** Draw the module graph. Library modules
  shouldn't reach back into `cmd/` or `main.rs`, and low-level modules
  (`net`, `dns`, `tls`, `secret`) shouldn't know about config files, sessions
  or the CLI. Cycles and arrows that cross the diagram are findings.
- **One place per decision.** If two modules each decide the same thing (which
  hosts are allowed, where a session dir lives, whether a value is a
  hostname), one of them should call the other.
- **Balanced modules** (M-BALANCED-MODULES). A 2000-line module that mixes a
  poll loop, HTTP parsing and policy checks is three modules. A module with one
  20-line function used once probably belongs to its only caller.
- **Long parameter lists and boolean flags** usually mean a missing type. Group
  values that always travel together into a struct, and replace `bool` or
  `Option` parameters that change behaviour with an enum or two functions
  (C-CUSTOM-TYPE).
- **Strong types at the boundary** (M-STRONG-TYPES, M-STRONG-TYPES-GUARD,
  C-NEWTYPE, C-VALIDATE). Parse once with `FromStr` or `TryFrom`, then pass
  the parsed type: a `Hostname` that can't hold an IP, a `PathBuf` rather
  than a `String` path, an enum rather than string prefixes like `"env://"`
  matched in several places. A newtype that exists for an invariant has a
  fallible constructor and private fields (C-STRUCT-PRIVATE).
- **Lifecycles as types.** When something moves through states (a session
  that's created, running and stopped, a connection that's handshaking,
  checked and relaying), consider one type per state whose methods consume
  `self` and return the next state, so a call in the wrong state doesn't
  compile. Only where it removes runtime checks or flags, not as decoration.
- **Expose intermediate results** (C-INTERMEDIATE). A function that parses a
  request and throws the parse away, making the next check parse again,
  should return the parsed value. Let the caller decide where data is copied
  (C-CALLER-CONTROL): take `&[u8]` or an owned value, not a clone made
  inside.
- **Cleanup in `Drop` never fails or blocks for long** (C-DTOR-FAIL,
  C-DTOR-BLOCK). Unmounting, killing a VM child or removing a session dir
  gets an explicit method that returns `Result`, and `Drop` is only the
  fallback.
- **Regular functions over associated ones** (M-REGULAR-FN). An `impl` block
  holds constructors and methods that use `self`. Helpers go at module level.
- **No visible generic nesting** (M-SIMPLE-ABSTRACTIONS, M-DI-HIERARCHY).
  Prefer a concrete type, then a generic, then `dyn Trait`. A trait with one
  implementation is a finding unless tests need the second.

### Errors and panics

- One error story per layer (M-APP-ERROR). The library uses
  `redan::error::Error`, the binary prints and exits. Flag stringly errors
  that callers match on, `map_err` that only repeats what `From` does
  (M-FROM-ERROR), and errors that lose the context a user needs to fix it
  (C-GOOD-ERR). Public functions document their `# Errors` and `# Panics`
  (C-FAILURE).
- A detected bug is a panic, not an `Err` (M-PANIC-ON-BUG), but guest and
  network input never panics: that's an `Err` or a refusal.

### Clarity

- Guard clauses with `let ... else`, let chains over nesting, no nested
  conditionals that read like ternaries.
- Plain steps over clever one-liners. An iterator chain is fine for
  filter/map/collect, a `for` loop is clearer with early exits or state.
- Delete redundant abstractions: a wrapper that only forwards, a helper called
  once whose name says less than its body, a constant used once next to its
  only use.
- Magic values get a named constant and a comment that says why that value
  and what breaks if it changes (M-DOCUMENTED-MAGIC).
- Consistent parameter order for the same concepts across functions
  (M-PARAMETER-CONSISTENCY): the thing being acted on first, ubiquitous
  context like the audit log last, closures last.
- Short names without the module baked in (M-SHORT-NAMES): `policy::load`
  over `policy::load_policy`. Getters have no `get_` prefix (C-GETTER), and
  conversions follow `as_`, `to_`, `into_` (C-CONV).
- Functions with a clear receiver are methods (C-METHOD), no out-parameters
  (C-NO-OUT).
- Every public item reachable through one path (M-SINGLE-ITEM-PATH), no
  `pub use` aliases left from earlier layouts.
- Docs describe the end state, not the design journey
  (M-NO-META-DESIGN-DOCUMENTATION). A module starts with a `//!` that says
  what it owns (M-MODULE-DOCS).

### Tests

- Tests check behaviour, not definitions (M-TAUTOLOGICAL-TESTS). A test that
  restates a constant or mirrors the implementation's branches is a finding.
- A test that only exercises a mock tests nothing. Security boundaries are
  never mocked.
- Integration tests live under `tests/` (M-INTEGRATION-TESTS), and test
  helpers live behind the `test-support` feature (M-TEST-UTIL).

## Keep the balance

Don't trade readability for fewer lines, don't merge unrelated concerns into
one function, and keep an abstraction that names a real domain concept even
when it's small. Security checks stay explicit and in one place, so a
reader of `screen` sees every refusal in order.

## Where redan's rules win

- Internal functions take `&str`, `&Path` and `&[u8]`, not `impl AsRef<_>`
  (instead of M-IMPL-ASREF).
- I/O isn't made mockable with runtime-dispatch enums (M-MOCKABLE-SYSCALLS).
  Split out a pure function instead, and test the I/O half against real
  infrastructure: a VM, `FakeUpstream`, Vault, a temp dir.
- Logging stays on the `log` crate with plain messages. Structured events
  (M-LOG-STRUCTURED) are the audit log's job.
- No allocator or `target-cpu` changes (M-MIMALLOC-APPS, M-TARGET-CPU)
  without a measurement.
- The code is sync. Adding an async runtime is an architecture change.

## Reporting a finding

Each finding names the file and line, the guideline it falls under, what it
costs today (what's harder to test, read or change), and the simpler shape.
Rank by how much the change simplifies the module graph, not by how easy it
is. Don't report a pure style preference that `cargo fmt` or clippy would
already settle.
