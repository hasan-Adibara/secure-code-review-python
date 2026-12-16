# Secure code review of Python: hunt the decisions, not the dangerous functions

`eval()` is the finding every scanner catches. The finding that matters is usually one line earlier: the place where someone decided what to trust -- a config value read from a database that governs whether a subprocess call gets `shell=True`, and nobody ever thought of that config as attacker-adjacent input. Twelve years of reviewing Python for red-team and product-security work have drilled one pattern into me: the dangerous line is almost never the dangerous function. My thesis: in Python more than any other language, the review's product is a trust map -- the drawing of where data crosses from lesser to greater privilege -- and grep is only the pencil.

The cost accounting starts before the first grep, because review time is the scarcest resource on any engagement. A scanner pass over a 100,000-line service flags 200 to 600 items; human triage at two minutes each is seven to twenty hours, most of it on non-findings. The trust-map-first method inverts that ratio: two to three hours of boundary drawing, then greps targeting junctions rather than functions, and a shortlist of a couple dozen items and perhaps thirty verification requests. The point is not speed -- it is that a review burning its first day on scanner noise produces a rushed, shallow map exactly where depth was the product.

## The trust map comes before the grep

My review starts by drawing three boundaries. First, where external input enters: HTTP handlers, queue consumers, file parsers, environment variables, and -- the one everyone forgets -- data read from the application's own database or cache, attacker-written data from an earlier request. Second, where privileges change: `subprocess`, file writes, deserialization, SQL/LDAP construction, template rendering, anything touching credentials. Third, where the two meet without a validation layer designed for that specific boundary.

Only then do I grep, and the greps target junctions, not functions. The ordering pays off for a simple reason: grepping a Python codebase for dangerous functions takes minutes and produces mostly non-findings, because dangerous functions are usually shadowed by safe wrappers or genuinely unreachable. Decision points require understanding what the developer believed about the data. A `subprocess.run(cmd, shell=True)` fed from an internal admin config is a finding only if the admin config is writable by someone short of a full admin -- which requires reading the auth model, which requires more than grep. That reading is the actual work, and it is also why two reviewers can run the same scanner against the same repo and produce findings an order of magnitude apart in value.

```
# the junction greps that pay, not the function greps
rg -n "shell\s*=\s*True" --type py
rg -n "(pickle|yaml)\.load[s]?\(" --type py
rg -n "\.extra\(|cursor\.execute\(f|text\(f\"" --type py
rg -n "verify\s*=\s*False|check_hostname|CipherString" --type py
rg -n "eval\(|exec\(|__import__|importlib" --type py
```

## The operator's forks

The first fork is where to begin reading. The tempting option is starting at the sink greps, which produce immediate candidates. Wrong turn, and it costs a specific way: without the entry-point inventory you cannot judge trust distance, so every candidate reads equally scary, and you either over-report `eval()` in an unreachable admin tool or under-report a queue consumer another tenant can write. The right sequence is entry points, then privilege edges, then the greps -- a cross-reference tool for a map you already hold.

The second fork comes when a sink has a wrapper: `safe_eval`, a sanitizer, a validation decorator. The tempting option is accepting the wrapper's name as its contract. Wrong turn, and the reason is Python-specific: the wrapper's power is exactly its reach, and wrappers routinely guard one pattern while the sink accepts adjacent ones. A sanitizer stripping quotes from a value flowing into an ORM `text()` fragment does nothing against identifier interpolation; a "safe eval" blocking builtins dies to dunder traversal unless it runs a real AST allowlist. Read the wrapper with the same suspicion as the sink, and test it with the adjacent pattern, not the documented one.

The third fork is severity: when a trust violation is confirmed, do you report the sink or the boundary? The tempting option is the sink -- concrete, line-numbered, triage-friendly. Wrong turn: fixing the sink leaves the class alive; I have re-found the same pickle boundary in three services of one client over two years because each fix was per-call. The right move is the boundary fix in the recommendation, sink as evidence, and -- the part that takes courage -- saying plainly that the class lives in the architecture, not the function.

## The sink catalog, filtered by what actually decides severity

The sink catalog is well known, so I record the conditions deciding whether each is a finding. `eval()`/`exec()`: the condition is input reachability with non-trivial trust distance; I once found `eval()` on a "trusted" job-spec field settable through a queue another tenant could write -- same function the scanner flagged, severity entirely in the trust map. `pickle.load()` and `yaml.load()` without `Loader=SafeLoader`: RCE by design, and the recurring real-world version is deserializing session or cache data from a store whose integrity boundary is weaker than the application's -- an unauthenticated Redis, a cache shared across tenants. The fix is architectural ("never unpickle data that crossed a privilege edge"), not per-call -- a statement scanners do not make.

`os.system` and `subprocess` with `shell=True`: the condition is metacharacter reachability, and the Python-specific miss is that `shlex.quote()` is the correct fix while teams apply validation handling spaces but not backticks or `$()`, advice pattern-matched from a different shell. SQL and LDAP construction: the obvious case is string formatting into queries; the subtle case is ORM raw fragments -- Django's `.extra()` and `.raw()`, SQLAlchemy's `text()` with interpolated fragments -- which pass human review because the word "ORM" on the line made the reviewer stop looking.

## The sink family nobody greps

`yaml.safe_load` is fine. `pickle`-backed multiprocessing is not: `ProcessPoolExecutor` pickles task arguments, and `marshal` and `shelve` carry the same execution primitive into data pipelines reviewers treat as plumbing. Every one of them is a deserialization sink wearing a plumbing uniform. The quantitative framing that convinces architecture teams: unpickling one attacker-controlled payload is a single gadget chain away from code execution, and the public gadget catalogs for common libraries run to dozens of chains -- the defender is not resisting one exploit, they are resisting a pattern library.

## The type system is not a validation layer

This is where Python review diverges from Java or C#. Everything is mutable, everything is duck-typed, and the language will not refuse to do something dangerous with the wrong type -- it will do something adjacent. The recurring instances: a path-traversal check that tests the string while the file API later resolves symlinks (`os.path.realpath` against the resolved destination, then `os.path.commonpath` containment, is the only correct check); JSON schema validation checking presence but not types, so an integer field arrives as a string carrying filter metacharacters into an ORM fragment; comparisons on user-controlled values where coercion is the intended confusion -- the classic is `Decimal`/`float` mixing in billing code, where `Decimal('0.1') == 0.1` is `False` and equality branches split in ways nobody traced.

Then the metadata trap: packaging. I review requirements and lockfiles for namespace confusion (an internal package name unclaimed on PyPI is a dependency-confusion finding, demonstrated at scale in the 2021 Birsan research against these companies), unpinned dependencies that resolve differently on the build host, and `setup.py` execution at install time -- code execution on developer machine and CI runner. A Python review that never opens `requirements.txt` has skipped one of the two places where strangers' code runs.

## Reviewing the seams: async, caching, and the second request

The findings that survive scanners live at the concurrency and caching seams. `asyncio` task ordering is not transactional -- a check-then-act sequence across `await` points is a race written casually, and I have converted exactly that into a double-redemption in a wallet flow. Flask-style mutable module globals (`current_app`-adjacent state, module-level dicts) shared across worker threads are silent cross-user data leaks; the tell is a global initialized at import and mutated per request. Cache layers (`functools.lru_cache` on an authenticated function) cache by arguments, not identity -- a weakly-keyed cache on a per-user function serves user A's data to user B, invisible at the function's own code.

Each is a trust decision expressed as an implementation detail, the whole thesis in miniature: Python's convenience features are trust amplifiers, and review asks, at every one, who else can reach this value.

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

The first failure is the unreachable sink that is not. You trace a `shell=True` call to an admin-only config source and mark it informational. Wrong recovery: stopping at the config's own code. Right recovery: asking who writes that config -- the admin API, a bulk import, a migration script copying it from staging. Half the "trusted config" paths I have broken were trusted only because the reviewer never walked the write side.

The second failure is the wrapper that works in the test and not in production. Your PoC against the sanitizer fails, so you close the candidate -- but the test payload went through a JSON round-trip that normalized the metacharacter your real attack needs. You notice when the sink receives a different byte sequence than you sent. Wrong recovery: declaring the wrapper safe on the failed test; right: instrumenting the sink (even a one-line log of the exact argument) and re-running the probe so the evidence is what the sink ate, not what you hoped.

The third failure is the review that finds everything and changes nothing. You deliver forty findings, the team fixes three sinks, and the trust map -- the actual product -- is filed as a nice-to-have. You notice when the next sweep finds the same boundaries under new function names. The recovery is structural: lead with the boundary fixes, rank sinks as evidence, and get the map attached to the architecture docs where refactors will see it.

## What a finished finding looks like

A well-formed finding has four parts: the sink (where the dangerous thing executes), the trust path (every step from attacker-reachable data to that sink, including the database and internal-API steps that make it non-obvious), the belief that failed, and the fix at the boundary rather than the sink. Removing `shell=True` fixes the instance; making job specs structured data instead of strings fixes the class.

On engagement discipline: I review the diff between the last security-relevant commit and the current tree first, because recently changed trust decisions have no operational history; and I read the tests last, because tests document the developer's beliefs more honestly than any design doc. In one review the entire finding chain surfaced from a test fixture that "helpfully" stubbed authentication to a fixed principal -- it showed exactly which boundary the real code never defended. The team's reaction, predictably, was that the test was wrong; the boundary stayed wrong for two more quarters.

## Telemetry for the review that missed something

The runtime instrumentation is one hook away, which is why I leave clients a working start rather than a citation:

```
import sys

def audit(event, args):
    if event in ("exec", "os.system", "subprocess.Popen", "pickle.loads"):
        log.warning("sink-hit event=%s args=%r", event, args)

sys.addaudithook(audit)   # PEP 578: turn every review-grep into a runtime tripwire
```

What remains observable when a reviewed trust decision is wrong: runtime, not source. Python's audit hooks (PEP 578, `sys.addaudithook`) emit events for `exec`, `compile`, `subprocess.Popen`, `os.system`, `urllib.Request`, and `pickle` -- a production audit hook that logs these with call-site context is the closest thing Python has to a sink tripwire. File-integrity and egress telemetry cover the rest: a service that suddenly opens `file://`-shaped paths outside its working directory, or establishes outbound connections to IP ranges its egress policy never listed, is a boundary that failed in production. Dependency-side: `pip-audit` and an SBOM diffed on every build catch the namespace and version confusion that source review of application code will never see.

The asymmetry that defines the class: source review happens once, by people with deadlines, against beliefs; the sink executes continuously against whatever actually arrives -- so instrument the sinks, and let production catch what the map missed.

A secure-code review is a trust-map exercise that happens to use grep -- find where the code decides what to believe, because that is where every real vulnerability lives, and no scanner knows what your code believes.

## Steel-manning the defense: the strongest defense is sandboxing at the boundary -- and Python's own packaging model undercuts it

The review finds the sinks; the runtime decides whether a sink is survivable. Sandboxing -- seccomp profiles, containers, OS isolation -- turns a shell-execution sink into a contained error, which is why the boundary is worth more than any amount of grep. The problem is Python's packaging culture: dependencies install with arbitrary setup hooks, wheels carry native code, and the "environment" is routinely a shared interpreter with host privileges. The container helps only if its own supply chain is sound, and the base image is another packaging decision. So the dialectic loops: the boundary is made of the same material as the code it isolates. What would actually hold? A minimal digest-pinned base image; dependency installation with build isolation and no legacy setup.py paths; runtime profiles removing syscalls the application never makes (audit-hook telemetry shows which); and accepting that some sinks will fire, which is why audit-hook egress correlation exists. Is that a lot of moving parts for one language? Yes, and the payoff is measured in the incident that does not happen -- exactly the kind of payoff that loses budget arguments. The review method's contribution is making the boundary gaps visible as findings, so the argument is held with evidence.

## The whole path once: one queue message from tenant write to shell execution

Follow the payload through the seams this file keeps flagging. (1) Entry -- a tenant-controlled string arrives on a queue; the producer validates shape, the consumer trusts it, and the seam is where the review begins. (2) Deserialization -- the consumer unpickles the message body because "the queue is internal"; the pickle is the sink, everything upstream was decoration. (3) Escalation -- the gadget chain runs a command under the worker's user; the worker holds credentials for the object store and the database, because one-service-one-role was a planning aspiration. (4) Lateral reach -- the shell lists the environment, finds the store token, and reads other tenants' buckets; no type ever promised isolation. (5) The boundary audit -- at every rung the artifact is visible: a subprocess spawn from a deserialization call, an egress to internal metadata, a credential in the environment. The audit-hook rule fires on rungs 3 through 5; nothing earlier catches it, because pickling is legitimate everywhere else in the codebase. (6) Containment -- with the runtime profile restricting the worker to its queue and its own bucket, the chain stops at rung 3 and the payload produces an exception, not a breach. (7) The report cites the seam, the sink, the credential scope, and the boundary delta, in that order, so the fix lands as three scoped changes rather than one sermon. The moral: the exploit is one line of code; the defense is three configuration decisions that were each somebody's postponed ticket.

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

The operational trap: audit hooks fail silent when not installed, so the histogram is also a liveness check.

## What I would hunt next

Two threads. First: sink-to-boundary mapping as a generated artifact -- for each sink the review catalogs, record whether the current runtime profile would contain it; the uncontained subset is the honest patch queue, and most teams have never seen theirs. Second: wheel-level audit -- hashing installed wheels against a reviewed allowlist and alerting on first-seen digests in production environments would have caught several public supply-chain incidents at install time; the tooling is an afternoon and the data already exists in the lockfile. Both move the boundary conversation from philosophy to checklist, which is where budgets can actually be won.

## Proof of concept

v5-poc/secure-code-review-python-poc.py is the audit-hook artifact in stdlib: an event recorder in audit-hook shape logs dangerous runtime events with stack context, and the correlator pairs file reads on fixture paths with egress in the same window -- the join is the pattern to hunt. The core:

```python
for fi, (fe, ftarget, fsrc) in files:
    for ei, (ee, etarget, _esrc) in egress:
        if ei > fi:
            joins.append((ftarget, etarget, fsrc))
```

Expected output: `[audit ]` lines for the watched program's `open` on `fixture/data.txt` and its `socket.connect` toward TEST-NET-3 (recorded only, nothing transmits), then a `[join ]` line -- file read immediately before egress -- and a `[verdict]` counting correlated pairs. A read is routine; a connect is routine; the pair is the finding.

## The lab

v5-lab/secure-code-review-python-lab.yml runs the recorder in a stock python container against the fixture. The lab stays on the detection side of the line the notes draw: the same hook pointed at a real service is the telemetry that would have caught the queue-message-to-shell trace.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## The senior layer

### Where the method runs out
`eval`, pickle, and SQL-string findings are the entry ticket; the senior surface is *Python's trust-transfer idioms* — `yaml.load` in a config path, `subprocess` with `shell=True` fed by anything, deserialization reaching into ORM filter construction, and the mutable-default/multiple-inheritance metaprogramming corners where framework magic becomes injection. At scale you are reviewing the framework boundaries: the Flask before_request, the Django middleware chain, the Celery task that re-parses what the web layer already validated.

### What senior operators do differently
Two disciplines past sinks: *the async trust gap* (state shared across coroutines, TOCTOU between check and use in async handlers — the race class Python's sync-era reviews never covered), and *the dependency boundary* (the vendored library doing the dangerous thing on your behalf, pinned two years ago; review the supply chain's code, not just its versions). The advanced proof includes a working PoC per finding, because Python's dynamicism means "should be exploitable" and "is exploitable" diverge more than in most languages.

### The hand-off
The methodology frame is `secure-code-review-methodology`; the C#-sibling review is `secure-code-review-dotnet`; the PHP sibling is `secure-code-review-php`; dependency context pairs with `supply-chain-attack-surface`.
