# Security Model

## Threat model

Redan assumes the guest VM may be compromised or running malicious code.
The proxy is the trust boundary. Secrets exist only in the host process
and are injected into HTTP requests at the network layer.

### What redan protects against

- **Secret exfiltration via file system**: secrets never touch the guest
  filesystem. The guest sees placeholder tokens in environment variables.
- **Planting files the host runs**: the project is shared read-write, so
  the guest could write a git hook, `.claude/settings.json`, `.mcp.json`,
  `.envrc` or a VS Code task that runs as you on the host later. Every
  project share goes through a FUSE filter on the host (`redan fuse-filter`),
  and libkrun shares the filter's mount instead of the directory. The filter
  checks each lookup, create, rename and link against a built-in read-only list
  (`filter::BUILT_IN`), so it also refuses paths that don't exist yet, renames
  of the directories above them, and setuid bits. The list doesn't count in
  `node_modules`, since packages ship such files, and a folder can't be moved
  out of there. Every `.git` directory is read-only except for what git writes
  there in daily use (objects, refs, the index, `HEAD` and the like), since
  `config`, `hooks`, `commondir` or a new nested `.git` would all run code on
  your next git command. Outside of git directories, `HEAD` is read-only by
  name. Git takes any folder with one as a repository and uses its config, so
  the guest can't create a repository in your project, not even a bare one.
  Inside a git directory it still can, in a folder like `.git/refs/x`, which git
  only uses if you go in there. redan refuses a mount whose source is a `.git`
  directory or inside one, since the paths in there don't have `.git` in them,
  and the filter's rules for it wouldn't match. Files the repository's config
  includes from the working tree, and the directory `core.hooksPath` points at,
  are read-only as well, from what host git reports when the session starts.
  That includes ones that don't exist yet, every link on the way there, config
  behind an `includeIf` that doesn't apply right now, the template git copies
  into new repositories, and the hooks and config of the git directory that your
  project's `.git` points at, like a bare clone in `.bare`. It counts across
  mounts, since one repository can keep its hooks in another. redan doesn't
  start if git can't read a repository or its config. Nothing can be moved into
  a git directory or out of one, or linked into one from outside. Symlinks into
  a git directory, FIFOs and device files are refused. A second mount of a
  folder goes by the same paths, so `.vscode/tasks.json` stays read-only in a
  mount of `.vscode`.
  Each refusal is an `fs_deny` audit event. If the filter
  dies, the guest gets `ENOTCONN`, not the unfiltered directory.
- **Loosening an admin policy**: `/etc/redan/policy.toml` only narrows.
  redan reads it with sudo's checks (root-owned and not group- or
  world-writable up to `/`, opened without following a link and checked
  on the open fd), and refuses to start if it's there but fails a check.
  The policy binds redan, not you: someone who wants around it can run an
  agent without redan.
- **Changes to the image**: every session of an image shares its
  directory, so the guest gets it read-only, as the lower layer of an
  overlay with a tmpfs on top. The session can write anywhere, and none of
  it reaches the image or the next session, in this project or any other.
  The CA, `/etc/redan/policy` and staged credentials come in through a
  per-session share that's read-only in the guest and deleted when the
  session ends.
- **Writes through links in the image**: when redan writes into an image
  outside a session (the build VM's CA, image metadata after a build or
  import), it resolves
  paths with `openat2(RESOLVE_IN_ROOT)`, the way the guest sees them, so a
  link the image shipped can't carry those writes to your files.
- **Secret exfiltration via unauthorized hosts**: the host allowlist
  gates injection. A request to `evil.com` carrying a GitHub placeholder
  gets the placeholder, not the token.
  If a real value ever reaches the guest, say through a response that
  scrubbing missed, a request carrying it to a host its secret isn't bound
  to is refused with a 403 and a `secret_for_other_host` audit event. The
  proxy looks for it in the request line, the headers, the body and decoded
  Basic credentials. A body streams through, so when the value comes late in
  an upload, the server has the part before it, but not the value.
- **Guest DNS exfiltration**: all guest DNS queries resolve to the
  gateway IP via synthetic DNS. No guest DNS queries leave the host.
  However, the host proxy makes real DNS queries (via the system
  resolver) when connecting upstream to the hostname specified in
  TLS SNI. A guest cannot exfiltrate secrets this way (it only has
  placeholders), but it could encode other data (source code, file
  contents) in DNS labels of hostnames it connects to. The upstream
  connection will fail (no server), but the DNS query reaches the
  attacker's authoritative nameserver.
- **Unauthorized outbound connections**: default-deny networking blocks
  connections to hosts not in the allowlist. The guest can only reach
  hosts you allow with `--allow-host` or `[network] allow` in
  `redan.toml`, your secrets' hosts, the `allowedDomains` in Claude
  Code's settings, and, when redan sets the agent up for you, the agent
  profile's own hosts and your git remotes' hosts. Entries from
  `--allow-host`, `[network] allow` and the imports are hostnames or
  `*.domain` patterns, and only `--allow-host`, your user config and a
  trusted `redan.toml` can turn the allowlist off with `"*"`. The git
  and Claude Code imports come from files the repo or the guest can
  write, so they can add hosts but never `"*"`. A host you named, on
  the command line, in a `--secret`, in your user config or through
  the agent profile, may also resolve to a private address (that's how
  you reach an internal git server). Hosts that only the project's
  `redan.toml`, the Claude Code import or the git remotes added can't,
  so a cloned repo can't point the guest at your machine or your LAN.
- **Secret exposure in logs**: `Debug` formatting on `SecretBinding`
  prints `[REDACTED]`. Secrets are wrapped in `Zeroizing<String>`
  and overwritten on drop.

### What redan does NOT protect against

#### Response scrubbing bypasses

Scrubbing matches literal secret values in HTTP responses. Headers get the
placeholder back. In a body, every byte of the value becomes a `*`, because
the guest already has the body's length by then. That means, a guest can
learn how long a secret is when a server sends it back.

Secrets reflected in any encoded form will not be caught:

- Base64 encoding
- URL-encoding (percent-encoding)
- JSON unicode escapes (`\u0041`)
- HTML entity encoding
- Compression (gzip, brotli) -- mitigated by stripping Accept-Encoding

The same goes for a secret that the guest fetches in pieces with `Range`
requests, and for one in the response of a host it isn't bound to.

Scrubbing is a safety net, not the load-bearing wall. The primary
defense is that secrets are only injected for allowed hosts.

#### Side-channel attacks

Redan does not implement constant-time operations for secret handling.

**Network timing**: `byte_replace()` scans linearly through HTTP data.
In `inject()`, the needle is the placeholder token (already known to
the guest), so timing reveals nothing about the secret value.
In `scrub()` and `mask()`, the needle is the secret value. A guest measuring
response arrival times could theoretically infer the secret length,
since `byte_replace()` runtime is proportional to `haystack.len() *
needle.len()`. In practice this is unexploitable: network latency
through the virtio-net socket, smoltcp TCP stack, and upstream TLS
connection adds orders of magnitude more jitter than the scan time
difference between a 20-byte and a 40-byte secret. When a server sends the
secret back in a body, the mask shows its length anyway.

**Speculative execution (Spectre/Meltdown class)**: The guest runs in
a KVM virtual machine with hardware-enforced address space isolation
(EPT/NPT). There is no shared memory between the host proxy process
and the guest. Modern Linux kernels enable Spectre mitigations by
default (IBPB on context switch, IBRS, STIBP) which protect the
branch predictor state across VM boundaries. libkrun inherits these
mitigations from KVM.

For environments where speculative execution attacks are a concern
(multi-tenant, hostile workloads), ensure the host kernel has
`spectre_v2=on` and `spec_store_bypass_disable=on`. These are
default on most distributions since 2019.

**Cache timing**: No shared caches between host proxy and guest.
KVM provides hardware cache partitioning on CPUs that support it
(Intel CAT/CDP). On CPUs without cache partitioning, cross-VM
cache timing attacks are theoretically possible but require the
guest to evict and measure cache lines with microsecond precision
while the host proxy runs -- the attack window is too small for
the one-shot nature of redan's secret injection.

#### Certificate revocation

Redan's upstream TLS client (rustls 0.23) does not check certificate
revocation status by default. If an upstream server's private key is
compromised and the certificate revoked, redan will still connect and
inject secrets.

rustls supports CRL-based revocation via `ServerCertVerifierBuilder::
with_crls()`, but this requires the caller to supply CRL data. There
is no automatic CRL fetching or OCSP stapling verification.

This matches the behavior of most TLS clients in the ecosystem:
curl, reqwest, ureq, and Go's net/http all skip revocation checks
by default. Browsers handle revocation through proprietary mechanisms
(Chrome's CRLSets, Firefox's OneCRL) that are not available to
library consumers.

Mitigations:
- Use short-lived API tokens with expiry rather than long-lived keys
- Rotate secrets regularly
- Monitor upstream certificate transparency logs for mis-issuance

If CRL checking is required for your environment, redan can be extended
with a custom `ServerCertVerifier` that fetches and caches CRLs. This
is not implemented because the operational complexity (CRL fetch
failures, stale CRL handling, OCSP responder availability) outweighs
the benefit for redan's primary use case of short-lived agent sessions
with API tokens.

#### HTTP/2 and HTTP/3

Redan forces ALPN negotiation to `http/1.1` and rejects any connection
that would use HTTP/2 or HTTP/3 binary framing. This is a deliberate
security decision: the inject/scrub path parses HTTP/1.1 headers as
text. Binary framing would bypass this parsing entirely.

#### WebSocket and protocol upgrades

Redan rejects HTTP Upgrade requests (including WebSocket) with
HTTP 501. After a `101 Switching Protocols` response, the connection
switches to an opaque binary protocol that bypasses HTTP scrubbing.

#### Browser mode

`--browser` starts Chrome on the host as your user and gives the guest its
debugging port (CDP), which means full control over Chrome. The guest can
then read and write files on your machine that no mount shares with it,
including stored tokens and paths the project filter protects, and make
Chrome bypass the proxy that applies the allowlist. Chrome's own sandbox
only protects you from the pages it opens.

The port has no password, so other users on your machine can connect to it
too while the session runs. The audit log doesn't record what Chrome loads.
Treat a session with `--browser` as if the agent ran on your machine. An
admin policy refuses `--browser`.

#### Domain fronting

The proxy injects secrets based on TLS SNI hostname and connects
upstream to that hostname. On shared CDN infrastructure (Cloudflare,
AWS CloudFront), the CDN may route on the request's Host header or
target rather than the SNI, so a request that names another origin
there could carry the injected secret to it.

Redan forwards one request per connection, and only when its target is
a path (`/...`) and it has exactly one Host header naming the SNI host,
alone or with `:443`. Anything else is refused before injection, with
421 Misdirected Request, or 400 for a second request behind the first.
Residual risk: if the allowed host itself routes internally based on
other headers or path components.

## Configuration trust

A `redan.toml` in the working directory is not like the guest: redan's host
process reads it, before the VM boots, with your own authority. It can read host
environment variables and Vault (`env://` / `vault://` secrets), mount host
paths into the guest, set a host `rootfs`, forward host-local ports, and write
host log files. So it is a second trust boundary. A hostile `redan.toml` in a
repo you cloned could exfiltrate your credentials or expose host files, none of
which the VM sandbox would stop, because the config runs before the sandbox.

Redan gates this. A config that stays within a safe subset (`image`, `command`,
guest `env`, hosts in `[network] allow`, and a project-workspace mount) needs no
trust, since none of it touches host authority. A config that reaches for any of
the above must be trusted first, and so must `allow = ["*"]`, which turns
default-deny egress off. Adding a host that isn't allowed anyway needs trust too
when redan stages an agent's login file, because the guest can read that file
and send it to every host it reaches (see "Staged credentials in the guest"):

- Interactively, redan prints exactly what the config would be allowed to do and
  asks before acting on it.
- Out of band, `redan trust` records the config (and `redan untrust` removes it).
- Without a terminal and without prior trust (CI, detached runs), redan does not
  use the config and tells you to run `redan trust`. It is never auto-trusted.

Trust is keyed by the project's own `redan.toml` and a SHA-256 of its
contents, so editing the file (for example, a compromised agent rewriting the
mounted `redan.toml`) invalidates trust until you review and trust it again.
The file itself isn't resolved for the key, so a `redan.toml` that links to
a config elsewhere needs trust of its own. The safe subset is enforced by
exhaustively classifying every config field, so a field added in a future
release cannot silently load without trust.

### What configuration trust does NOT protect against

Trust is a machine-local consent record, not a cryptographic signature. The
store (`~/.local/state/redan/trust.json`, mode 0600) is protected only by
filesystem permissions. It defends against two things: the sandboxed guest
agent, which can edit the mounted `redan.toml` but cannot reach the host-side
store (and any edit changes the content hash, so trust drops); and accidentally
acting on a config you never reviewed.

It does **not** defend against a process already running as your user on the
host. That process can rewrite the store, re-trust a malicious file, or read
your secrets and `~/.ssh` directly without going near redan; it has won by other
means, and no trust record would stop it. This is the same posture as direnv,
mise, and git's `safe.directory`. Signing the config would defend a
*legitimately signed* file against tampering, but redan's actual risk is a
config you have not reviewed, which a signature you happen to trust does not
address.

#### What the project filter doesn't cover

The guest can still write git history. A commit it makes can change
`.claude/settings.json` or a hook script without touching the files in the
working tree, and your next `git checkout`, `merge`, `reset --hard` or
`stash pop` of that commit writes them on the host. Protected configuration
can also run ordinary project files the guest can change, like `package.json`
scripts that a husky hook calls, or a script from the project that your git
config names in an alias or a filter. Review what an agent committed, like any
other contributor's work, before you check it out.

To commit, the guest has to write the index, branches and objects of your
repository, and git on your machine trusts what's in them. After a session, git
commands like `restore`, `reset` or `commit` can therefore read or write files
that the guest chose, also protected ones and ones outside the project. The
filter goes by path and can't see that. If the guest doesn't have to commit, add
`read_only = [".git"]` to `[files]`, and it can't change anything in there. If
your `.git` is a file that points at another directory, like `.bare`, list that
one too.

A bare repository somewhere in your project, like a test fixture, has a config
that the guest can change, and git uses it when you run git in that folder. It
can also come with a commit. You can turn that off with
`git config --global safe.bareRepository explicit`. Git then only uses a bare
repository if you name it with `--git-dir`.

A rebase or a cherry-pick of several commits has a list of steps in `.git`, and a
step can be a command. If the guest leaves one unfinished, have a look at
`git rebase --edit-todo` before you run `git rebase --continue`, or drop it with
`git rebase --quit`. `git rebase --abort` applies the changes that the rebase
stashed, and the guest can pick those too.

The guest can make symlinks that lead out of the project. They don't get it
anywhere itself, since it only sees its own files there. But a tool on your
machine that writes through one, like a formatter, writes to where it leads. The
guest can't put links into a git directory, so git itself doesn't do that. redan
refuses a mount or an audit log if a link in your project, in another mount or in
any git checkout leads it out of there. It can't tell if an earlier session used
another folder, so look for links before you mount something from one.

The filter refuses a symlink into a git directory by the path's text. A relative
link inside a directory the guest then moves, or a chain of links, can still lead
into one. Git would then use a repository that the guest made in there, if you
follow it.

In `node_modules`, only `.git`, `HEAD` and your own rules are protected. Don't
start your editor or an agent in there, or in a folder that's a link into it,
which the guest can make anywhere in the project.

A file you hard-linked yourself to a protected path, under a name that
isn't protected, can be changed through that name. The filter only knows
the names the guest uses.

#### Staged credentials in the guest

When redan stages an agent's credential files (Claude's `.credentials.json`,
Pi's `auth.json`) into the guest, those are real secrets written to the guest
filesystem as plaintext. They land in the agent's home, which is a host
directory per project under `~/.local/state/redan/homes/` (the directory mode
0700, the file 0600), and in the per-session share until the session ends. This is the one exception to
"secrets never touch the guest": a deliberate fallback for agents that need
their own credential files. The network-injected path (`ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`)
keeps the secret host-side and is preferred.

While a login file is in the guest, a project can't add hosts without asking
you: the ones in its `redan.toml` need trust, and the ones in its Claude Code
settings are left out. The agent's own hosts, your git remotes' hosts and the
ones you allow yourself stay reachable, so that's where the file could still
go. The copy stays in the agent's home after the session, so these sessions have
a home of their own, which a session that uses a token never sees. redan doesn't
know about a login you do yourself inside the guest. That one stays in the home
of the session you did it in, without the rules above.

`redan stop`, closing the terminal, and Ctrl-C while the session starts all end
the session properly, so the share gets deleted then too. Once the guest runs,
Ctrl-C goes to the agent. If redan crashes or gets a SIGKILL from something
other than `redan stop`, the share stays in
`~/.local/state/redan/sessions/<id>/guest/` until you start the next session, or
run `redan stop <id>` or `redan sessions remove`.
