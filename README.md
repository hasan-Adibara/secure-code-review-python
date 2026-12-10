# Secure code review of Python: hunt the decisions, not the dangerous functions

`eval()` is the finding every scanner catches. The finding that matters is usually one line earlier: the place where someone decided what to trust -- a config value read from a database that governs whether a subprocess call gets `shell=True`, and nobody ever thought of that config as attacker-adjacent input. Twelve years of reviewing Python for red-team and product-security work have drilled one pattern into me: the dangerous line is almost never the dangerous function. My thesis: in Python more than any other language, the review's product is a trust map -- the drawing of where data crosses from lesser to greater privilege -- and grep is only the pencil.

The cost accounting starts before the first grep, because review time is the scarcest resource on any engagement. A scanner pass over a 100,000-line Python service flags on the order of 200 to 600 items; human triage at two minutes each is seven to twenty hours, most of it spent on non-findings. The trust-map-first method inverts that ratio: two to three hours of boundary drawing, then greps that target junctions rather than functions, and the resulting shortlist runs to a couple dozen items and perhaps thirty verification requests. The point is not speed. It is that a review process which burns its first day on scanner noise produces a rushed, shallow map exactly where depth was the product.

## The trust map comes before the grep

My review starts by drawing three boundaries on the codebase. First, where external input enters: HTTP handlers, message-queue consumers, file parsers, environment variables, and -- the one everyone forgets -- data read from the application's own database or cache, which is attacker-written data from some earlier request. Second, where privileges change: `subprocess`, file writes, deserialization, SQL/LDAP construction, template rendering, and anything touching credentials. Third, where the two meet without a validation layer designed for that specific boundary.

Only then do I grep, and the greps target junctions, not functions. The ordering pays off for a simple reason: grepping a Python codebase for dangerous functions takes minutes and produces mostly non-findings, because dangerous functions are usually shadowed by safe wrappers or genuinely unreachable. Decision points require understanding what the developer believed about the data. A `subprocess.run(cmd, shell=True)` fed from an internal admin config is a finding only if the admin config is writable by someone short of a full admin -- which requires reading the auth model, which requires more than grep. That reading is the actual work, and it is also why two reviewers can run the same scanner against the same repo and produce findings an order of magnitude apart in value.

```
# the junction greps that pay, not the function greps
rg -n "shell\s*=\s*True" --type py
rg -n "(pickle|yaml)\.load[s]?\(" --type py
rg -n "\.extra\(|cursor\.execute\(f|text\(f\"" --type py
rg -n "verify\s*=\s*False|check_hostname|CipherString" --type py
rg -n "eval\(|exec\(|__import__|importlib" --type py
```

## The operator decision path

The first fork is where to begin reading. The tempting option is to start at the sink greps, because they produce immediate candidates. Wrong turn, and it costs a specific way: without the entry-point inventory you cannot judge trust distance, so every candidate reads as equally scary, and you either over-report `eval()` in a genuinely unreachable admin tool or under-report a queue consumer whose messages another tenant can write. The right sequence is entry points, then privilege edges, then the greps -- the greps are a cross-reference tool for a map you already hold.

The second fork comes when a sink has a wrapper: `safe_eval`, a sanitizer, a validation decorator. The tempting option is to accept the wrapper's name as its contract. Wrong turn, and the reason is Python-specific: the wrapper's power is exactly its reach, and wrappers routinely guard one pattern while the sink accepts adjacent ones. A sanitizer that strips quotes from a value flowing into an ORM `text()` fragment does nothing against identifier interpolation; a "safe eval" that blocks builtins dies to dunder traversal unless it runs a real AST allowlist. The right move is reading the wrapper with the same suspicion as the sink, and testing it with the adjacent pattern, not the documented one.

The third fork is severity: when a trust violation is confirmed, do you report the sink or the boundary? The tempting option is the sink -- it is concrete, it has a line number, triage likes line numbers. Wrong turn, because fixing the sink instance leaves the class alive; I have re-found the same pickle boundary in three different services of one client over two years because each fix was per-call. The right move is the boundary fix in the recommendation, with the sink as evidence, and -- the part that takes courage -- saying plainly in the report that the class lives in the architecture, not the function.

## The sink catalog, filtered by what actually decides severity

The sink catalog is well known, so I record the conditions that decide whether each is a finding. `eval()`/`exec()`: the condition is input reachability with non-trivial trust distance; I once found `eval()` on a "trusted" job-spec field settable through a queue another tenant could write -- same function the scanner flagged, severity entirely in the trust map. `pickle.load()` and `yaml.load()` without `Loader=SafeLoader`: RCE by design, and the recurring real-world version is deserializing session or cache data from a store whose integrity boundary is weaker than the application's -- an unauthenticated Redis on an internal network, a cache shared across tenants. The fix is architectural ("never unpickle data that crossed a privilege edge"), not per-call, which is a statement scanners do not make.

`os.system` and `subprocess` with `shell=True`: the condition is metacharacter reachability, and the Python-specific miss is that `shlex.quote()` is the correct fix while teams apply input validation that handles spaces but not backticks or `$()`, pattern-matched from shell advice written for a different shell. SQL and LDAP construction: the obvious case is string formatting into queries; the subtle case is ORM raw fragments -- Django's `.extra()` and `.raw()`, SQLAlchemy's `text()` with interpolated fragments -- which pass human review because the word "ORM" on the line made the reviewer stop looking.

## The sink family nobody greps

`yaml.safe_load` is fine. `pickle`-backed multiprocessing is not: `ProcessPoolExecutor` pickles task arguments, and `marshal` and `shelve` carry the same execution primitive into data pipelines reviewers treat as plumbing. Every one of them is a deserialization sink wearing a plumbing uniform. The quantitative framing that convinces architecture teams: unpickling one attacker-controlled payload is a single gadget chain away from code execution, and the public gadget catalogs for common libraries run to dozens of chains -- the defender is not resisting one exploit, they are resisting a pattern library.

## The type system is not a validation layer

This is where Python review diverges most from Java or C#. Everything is mutable, everything is duck-typed, and the language will not refuse to do something dangerous with the wrong type -- it will do something adjacent. The recurring instances: a path-traversal check that tests the string while the file API later resolves symlinks (`os.path.realpath` against the resolved destination, then `os.path.commonpath` containment, is the only correct check); JSON schema validation that checks field presence but not types, so an integer field arrives as a string carrying filter metacharacters into an ORM fragment; comparisons on user-controlled values where coercion is the intended confusion -- the classic is `Decimal`/`float` mixing in billing code, where `Decimal('0.1') == 0.1` is `False` and equality branches split in ways the developer never traced.

Then the metadata trap: packaging. I review requirements and lockfiles for namespace confusion (an internal package name unclaimed on PyPI is a dependency-confusion finding -- the 2021 Alex Birsan research demonstrated this at scale against exactly the kinds of companies I assess), unpinned dependencies that resolve differently on the build host, and `setup.py` execution at install time, which is code execution on the developer machine and the CI runner. A Python review that never opens `requirements.txt` has skipped one of the two places where strangers' code runs.

## Reviewing the seams: async, caching, and the second request

The findings that survive every scanner live at Python's concurrency and caching seams. `asyncio` task ordering is not transactional -- a check-then-act sequence across `await` points is a race the developer wrote casually, and I have converted exactly that into a double-redemption in a wallet flow. Flask-style mutable module globals (`current_app`-adjacent state, module-level dicts) shared across worker threads are silent cross-user data leaks; the tell is a global initialized at import and mutated per request. Cache layers (`functools.lru_cache` on an authenticated function) cache by arguments, not identity -- an unkeyed or weakly-keyed cache on a per-user function serves user A's data to user B, and it is invisible at the function's own code.

Each of these is a trust decision expressed as an implementation detail, which is the whole thesis in miniature: Python's convenience features are trust amplifiers, and review means asking, at every one of them, who else can reach this value.

| Python sink | Trigger condition | Correct boundary fix | Scanner sees it? |
|---|---|---|---|
| `eval()` on stored job spec | queue writable cross-tenant | structured schema at queue boundary | yes, context no |
| `pickle.load` on cache data | store integrity < app integrity | signed/encrypted serialization or no-pickle policy | yes |
| `subprocess shell=True` | metacharacters from config | `shlex.quote()` or argv list | yes |
| `yaml.load` (no Loader) | any cross-boundary data | `yaml.safe_load` | yes |
| ORM raw fragment | identifier interpolation | allowlist identifiers, not values | rarely |
| `lru_cache` on per-user fn | args lack user identity | key includes principal or drop cache | no |
| symlink-following open | path check on string, not target | `realpath` + `commonpath` containment | no |

## Failure modes and how they lie to you

The first failure is the unreachable sink that is not. You trace a `shell=True` call to a config source, the config is admin-only, you mark it informational. Wrong recovery is stopping at the config's own code. Right recovery is asking who writes that config -- through the admin API, through a bulk-import feature, through a migration script that copies it from staging. Half the "trusted config" paths I have broken were trusted only because the reviewer never walked the write side.

The second failure is the wrapper that works in the test and not in production. Your PoC against the sanitizer fails, so you close the candidate -- but the test payload went through a JSON round-trip that normalized the metacharacter your real attack needs. How you notice: the sink receives a different byte sequence than you sent. Wrong recovery is declaring the wrapper safe on the failed test; right recovery is instrumenting the sink (even a one-line log of the exact argument at the sink) and re-running the probe so the evidence is what the sink ate, not what you hoped it would.

The third failure is the review that finds everything and changes nothing. You deliver forty findings, the team fixes the top three sinks, and the trust map -- the actual product -- is filed as a nice-to-have. How you notice: the next engagement's sweep finds the same boundaries under new function names. The recovery is structural: lead the report with the boundary fixes, rank sinks as evidence rather than as the finding list, and get the map attached to the architecture documentation where refactors will actually see it.

## What a finished finding looks like

A well-formed finding from this method has four parts: the sink (where the dangerous thing executes), the trust path (every step from attacker-reachable data to that sink, including the steps through the database and internal APIs that make it non-obvious), the belief that failed (what the developer assumed about the data at the boundary), and the fix at the boundary rather than at the sink. Removing `shell=True` fixes the instance; changing the config pipeline so job specs are structured data instead of strings fixes the class.

On engagement discipline: I review the diff between the last security-relevant commit and the current tree first, because trust decisions changed recently are the ones without operational history; and I read the tests last, because tests document the developer's beliefs more honestly than any design doc. In one review the entire finding chain surfaced from a test fixture -- a fixture that "helpfully" stubbed authentication to a fixed principal taught me exactly which boundary the real code never defended. The team's reaction, predictably, was that the test was wrong; the boundary, of course, stayed wrong for two more quarters.

## Telemetry for the review that missed something

The runtime instrumentation is one hook away, which is why I always leave clients a working starting point rather than a citation:

```
import sys

def audit(event, args):
    if event in ("exec", "os.system", "subprocess.Popen", "pickle.loads"):
        log.warning("sink-hit event=%s args=%r", event, args)

sys.addaudithook(audit)   # PEP 578: turn every review-grep into a runtime tripwire
```

What remains observable when a reviewed trust decision is wrong: runtime, not source. Python's audit hooks (PEP 578, `sys.addaudithook`) emit events for `exec`, `compile`, `subprocess.Popen`, `os.system`, `urllib.Request`, and `pickle` -- a production audit hook that logs these with call-site context is the closest thing Python has to a sink tripwire. File-integrity and egress telemetry cover the rest: a service that suddenly opens `file://`-shaped paths outside its working directory, or establishes outbound connections to IP ranges its egress policy never listed, is a boundary that failed in production. Dependency-side: `pip-audit` and an SBOM diffed on every build catch the namespace and version confusion that source review of application code will never see.

The asymmetry that defines the class: source review is done once, by people with deadlines, against beliefs; the sink executes continuously, against whatever actually arrives -- so instrument the sinks, and let production catch what the map missed.

A secure-code review is a trust-map exercise that happens to use grep -- find where the code decides what to believe, because that is where every real vulnerability lives, and no scanner knows what your code believes.

## The dialectic: the strongest defense is sandboxing at the boundary -- and Python's own packaging model undercuts it

The review finds the sinks; the runtime decides whether a sink is survivable. Sandboxing -- seccomp profiles, containers, OS-level isolation -- turns a shell-execution sink into a contained error, which is why the boundary is worth more than any amount of grep. The problem is Python's packaging culture: dependencies install with arbitrary setup hooks, wheels carry native code, and the "environment" is routinely a shared interpreter with full host user privileges. The container helps only if the container's own supply chain is sound, and the base image is another packaging decision. So the dialectic loops: the boundary is made of the same material as the code it isolates. What would actually hold? A minimal, digest-pinned base image; dependency installation with build isolation and no legacy setup.py paths; runtime profiles that remove syscalls the application demonstrably never makes (the audit-hook telemetry in this file is how you learn which those are); and accepting that some sinks will fire, which is why the audit hook egress correlation exists. Is that a lot of moving parts for one language's hygiene? It is, and the payoff is measured in the incident that does not happen -- which is exactly the kind of payoff that loses budget arguments. The review method's contribution is making the boundary gaps visible as findings, so the argument is at least held with evidence.

## End-to-end trace: one queue message from tenant write to shell execution

Follow the payload through the seams this file keeps flagging. (1) Entry -- a tenant-controlled string arrives on a queue; the producer validates shape, the consumer trusts it, and the seam between them is where the review begins. (2) Deserialization -- the consumer unpickles the message body because "the queue is internal"; the pickle is the sink, and everything upstream was decoration. (3) Escalation -- the gadget chain runs a command under the worker's user; the worker holds credentials for the object store and the database, because one service one role was a planning aspiration. (4) Lateral reach -- the shell lists the environment, finds the store token, and reads other tenants' buckets; the type system never objected because no type ever promised isolation. (5) The boundary audit -- at every rung, the artifact is visible: a subprocess spawn from a deserialization call, an egress to internal metadata, a credential in the environment. The audit-hook rule later in this file fires on rungs 3 through 5; nothing earlier catches it, because pickling is a legitimate operation everywhere else in the codebase. (6) Containment -- with the runtime profile restricting the worker to its queue and its own bucket, the chain stops at rung 3 and the payload produces an exception instead of a breach. (7) The review finding -- the report cites the seam, the sink, the credential scope, and the boundary delta, in that order, so the fix lands as three scoped changes rather than one sermon. The trace's moral: the exploit is one line of code; the defense is three configuration decisions that were each somebody's postponed ticket.

## Actor tiers on the same weakness

A mass scanner finds pickle consumers only when they are exposed; internal queue seams are invisible to external scanning, which is why the commodity tier rarely reaches them. A targeted adversary who obtains any foothold inside the VPC treats every internal queue and cache as an attack surface and picks the sink matching the worker's version; their prerequisite is the foothold, so the boundary work matters most exactly where they arrive. A supply-chain adversary skips the application entirely: one malicious wheel in the dependency tree executes inside the worker with all its privileges, and the review never sees it because the sink is in the dependency, not the code. Three tiers, one conclusion: credential scoping and the audit hook are the only controls that touch all three.

## Detection artifact: PEP 578 audit hook with egress correlation

```text
# detection_rule: audit hook sink + egress correlation
# intent: make dangerous runtime events observable and correlated
DEPLOY:   sys.addaudithook in worker entrypoints (PEP 578)
EVENTS:   exec, compile, subprocess spawn, pickle.loads, open on
          sensitive paths, socket.connect, os.environ reads
ENRICH:   correlate hook events with subsequent egress within 10s:
          exec/connect pair from one process = P2
          pickle.loads followed by exec = P1 (deserialization chain)
SUPPRESS: documented compile/queue frameworks by path prefix, with owners
TUNE:     monthly review of event histogram; a hook that fires 0 times is
          either a quiet estate or a hook that was never imported (verify)
```

The last line is the operational trap: audit hooks fail silent when not installed, so the histogram is also a liveness check.

## What I would hunt next

Two threads. First: sink-to-boundary mapping as a generated artifact -- for each sink the review catalogs, record whether the current runtime profile would contain it; the uncontained subset is the honest patch queue, and most teams have never seen theirs. Second: wheel-level audit -- hashing installed wheels against a reviewed allowlist and alerting on first-seen digests in production environments would have caught several public supply-chain incidents at install time; the tooling is an afternoon and the data already exists in the lockfile. Both move the boundary conversation from philosophy to checklist, which is where budgets can actually be won.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
