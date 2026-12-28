# Endpoint And Named-Object Squattability Map

A Binary Ninja helper that maps first-writer squattability across a compiled Windows
binary's two shared-namespace surfaces: the RPC endpoint-mapper registrations and the
named-object creation sites. It lists the registrations and object creation sites whose
resolved operands let a lower-privileged process pre-create the name or win by registering
first, plus low-severity review rows for sites whose operands it could not resolve. A row
is a lead to check by hand, not a confirmed finding: an object whose name operand could not
be resolved is listed even when it later turns out to have no name (see Limitations).

Each reported row falls into one of three categories (a tracked site that matches none of
them, such as a protocol-sequence call or an object whose name operand is read as NULL,
produces no row):

- `EPM-dynamic-first-writer`: an `RpcEpRegister` or `RpcEpRegisterNoReplace` advertises a
  dynamic endpoint with no fixed endpoint, so the endpoint mapper hands clients the first
  registrant. A process that registers the interface first wins the endpoint
  (CWE-283, CWE-668). `RpcEpRegisterNoReplace` does not evict an existing entry, so a
  pre-registered squatter is kept.
- `pipe-without-FIRST_PIPE_INSTANCE`: a named pipe is created without
  `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a process that pre-creates the pipe keeps the first
  instance and its DACL and the server joins the squatter's pipe (CWE-421). When another
  site creates the same resolved pipe name with the flag, the unflagged site is a later
  instance of a guarded pipe and is reported as a low-severity review row naming the guarded
  site.
- `port/object-without-SD`: an ALPC port or named event, section, mutex, semaphore, timer or
  job object is created with a NULL or permissive security descriptor in a shared
  namespace, so a lower-privileged process can open or pre-create the name (CWE-668). A
  named pipe given an explicit NULL DACL is reported here too: that DACL grants
  `FILE_CREATE_PIPE_INSTANCE` to everyone, so another process can add its own instance
  even when `FILE_FLAG_FIRST_PIPE_INSTANCE` is set.

The analysis core is pure Python. It takes the facts a caller gathers from Binary Ninja
(the endpoint-registration and protocol-sequence call sites, and the named-object creation
sites, each with whatever creation-flag and security-descriptor operands the caller could
resolve) and produces one squattability map. The plugin's own command reads only constants
at the call site (see Limitations). The core never reads bytes, so a caller outside Binary
Ninja can run it on the same facts passed as a dict
(`{"registrations": [...], "objects": [...]}`).

## Installation

Install via the Extension Manager (`Plugins > Manage Extensions`), or clone this repository
into your user plugins folder (`Plugins > Open Plugin Folder...`).

## Usage

In any view, run `Plugins > Endpoint Object Squattability > Map Squattability`. The command
gathers the binary's endpoint-registration and named-object creation facts from the High
Level IL of the functions that reference a tracked callee (found through the callee symbols
and their code references; every function is walked when the binary has no such symbol)
and shows the squattability map as a Markdown report grouped by category, most severe
first. Each row names the function that contains the site. The report is also written to
the log.

A binary with no squattable site reports no rows. At most 65,536 sites are read per surface,
and the map keeps at most 65,536 rows, dropping the least severe first (`MAX_SITES` and
`MAX_ROWS` in `core/model.py`). When a cap is reached, or a scan budget stops the analysis
early, the report prints its counts as `at least N`.

## Settings

Settings live in the `Endpoint Object Squattability` group.

| Key | Title | Meaning |
| --- | --- | --- |
| `endpoint_object_squattability.showReport` | Show Report | Show a Markdown report after a scan; with it off, the map only goes to the log. |

## Limitations

- Call sites are matched by callee name against a built-in set of registration and
  named-object creation functions, resolved from the symbol at a direct call's target.
  Indirect calls and calls to functions outside the set are not classified. The set holds,
  with their `A` and `W` spellings where those exist: `RpcEpRegister`,
  `RpcEpRegisterNoReplace`, `RpcServerUseProtseq`, `RpcServerUseProtseqEp`,
  `RpcServerUseProtseqIf` (each also as `Ex`) and `RpcServerUseAllProtseqs` (also as `Ex`,
  `If` and `IfEx`); `CreateNamedPipe`, `CreateMailslot`, `CreateEvent`, `CreateMutex`,
  `CreateSemaphore`, `CreateWaitableTimer` (the last four also as `Ex`), `CreateFileMapping`,
  `CreateFileMappingNuma`, `CreateFileMappingFromApp`, `CreateFileMapping2` and
  `CreateJobObject`; and both the `Nt` and the `Zw` spelling of
  `AlpcCreatePort`, `CreatePort`, `CreateWaitablePort`, `CreateNamedPipeFile`,
  `CreateMailslotFile`, `CreateEvent`, `CreateKeyedEvent`, `CreateMutant`, `CreateSection`
  (and `Ex`), `CreateSemaphore`, `CreateTimer`, `CreateTimer2`, `CreateJobObject`,
  `CreateSymbolicLinkObject` and `CreateDirectoryObject` (and `Ex`). Mailslots, keyed
  events, symbolic links and object directories are reported under the `other` kind, and
  only when their security descriptor is resolved as squattable.
- When the plugin's own command gathers the facts, an endpoint operand is read only from
  the protocol-sequence posture of the binary: `RpcEpRegister` itself carries no literal
  endpoint, so a dynamic endpoint is inferred when the binary binds only dynamic protocol
  sequences, and reported at medium severity. A caller that supplies a resolved endpoint
  operand (for example from a value-set analysis) can mark it dynamic outright.
- The protocol-sequence posture is read from the callee name only: every
  `RpcServerUseProtseqEp` call counts as a fixed endpoint, even one whose `Endpoint`
  argument is NULL. A binary that binds only through such calls therefore gets no
  `EPM-dynamic-first-writer` row for its `RpcEpRegister` sites.
- The command reads the security-descriptor operand conservatively: a NULL constant is
  reported; a non-NULL constant `SECURITY_ATTRIBUTES` pointer is read from the
  binary, and its `lpSecurityDescriptor` field decides (non-NULL is an explicit descriptor,
  NULL in read-only data is a NULL descriptor, NULL in writable data or an unreadable field
  is left unresolved); a descriptor computed through a variable, including a stack
  `SECURITY_ATTRIBUTES`, is left unresolved (a review row). The permissive (explicit NULL
  DACL) posture is detected only when the caller supplies it.
- The native (`Nt`/`Zw`) creation calls carry their name and descriptor in an
  `OBJECT_ATTRIBUTES` structure. Only a NULL constant `ObjectAttributes` is read (an
  unnamed object, not reported); any other value leaves the name and descriptor unresolved
  (a review row).
- The namespace of a named object is read from a resolved name prefix; named pipes and ALPC
  ports are treated as machine-global regardless of any prefix. An unresolved name is
  still reported, at the severity a shared-namespace name gets.
- A name operand is resolved only when it is a constant at the call site. A NULL name that
  reaches the call through a local variable (the compiler often keeps the zero in a
  register or a variable that High Level IL prints as `lpName = nullptr` before the call),
  or a NULL `ObjectName` inside a stack `OBJECT_ATTRIBUTES`, reads as an unresolved name,
  so an unnamed object can be listed as "a name". On Windows system DLLs this produced
  false object rows (an unnamed section reported at medium, an unnamed event as a review
  row).
- A name built at run time is not resolved even when its format string fixes the prefix.
  The WIL `ProcessLocalStorageData` mutex and semaphore, named from
  `Local\SM0:%lu:%lu:%hs` (session local and process-id scoped), were reported as "unknown
  namespace" at medium severity in each measured binary that links that helper; in one
  measured set of Windows binaries they were 8 of the 15 medium rows.
- A row gives the call site and its posture. The same leads (for
  example `RpcServerUseProtseqW` with no `RpcServerUseProtseqEp*` plus `RpcEpRegisterW`,
  or a named global event string) are also visible in the import table and the strings
  view, and a row does not print a name it could not resolve.
- Measured on x64 Windows system DLLs and executables only; other architectures are
  untested. No named-pipe site was reachable in the measured facts, so the
  `pipe-without-FIRST_PIPE_INSTANCE` category has not been checked on real files.

## Prior art

Several projects and bodies of research examine the Windows RPC endpoint and named-object
attack surface; this plugin produces a static, cross-surface first-writer squattability map
over a compiled binary. No code from these projects is used; the
implementation follows the public Microsoft Learn API documentation (`RpcEpRegister`,
`RpcServerUseProtseqEp`, `CreateNamedPipe`, `FILE_FLAG_FIRST_PIPE_INSTANCE`,
`NtAlpcCreatePort`, named-object creation and `SECURITY_ATTRIBUTES`) and the public CWE
definitions.

- [Klocwork](https://help.klocwork.com/) (Perforce; commercial, closed-source) ships the
  `SV.PIPE.CONST` and `SV.PIPE.VAR` checkers, which flag `CreateNamedPipe` used without
  `FILE_FLAG_FIRST_PIPE_INSTANCE` (CWE-421). Those checkers analyze C/C++ source; this plugin
  works on a compiled binary and adds the endpoint-mapper and named-object
  security-descriptor surfaces alongside the pipe-flag signal.
- "You Snooze You Lose: RPC-Racer Winning RPC Endpoints Against Services"
  ([SafeBreach](https://www.safebreach.com/blog/you-snooze-you-lose-winning-rpc-endpoints),
  Ron Ben Yizhak) documents the endpoint-mapper first-registrant-wins behavior that the
  `EPM-dynamic-first-writer` row flags statically.
- James Forshaw (Google Project Zero) documents named-pipe and ALPC squatting and the
  `FILE_FLAG_FIRST_PIPE_INSTANCE` mitigation, and publishes
  [NtObjectManager / the sandbox attack-surface tools](https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools)
  (Apache-2.0), whose `Get-AccessibleAlpcPort` enumerates live ALPC ports and tests token
  access. That is a runtime check of a live system; this plugin reads the creation-site
  posture of a binary.
- [RPC-Racer](https://github.com/SafeBreach-Labs/RPC-Racer) (SafeBreach Labs, Ron Ben Yizhak;
  BSD-3-Clause) is a runtime proof of concept that races the endpoint mapper, and
  [ALPChecker](https://github.com/AnastasiKro/ALPChecker) (Anastasiia Kropova and Igor
  Korkin) compares live client and server ALPC port structures to detect spoofing. Both
  inspect or exercise a running system rather than a static binary.
- [RPC Toolkit](https://github.com/akamai/akamai-security-research/tree/main/rpc_toolkit)
  (Akamai; Apache-2.0) and
  [RPC-Triage](https://github.com/talha-nazeef-ahmed/RPC-Triage) (talha-nazeef-ahmed; MIT)
  statically report RPC interface registration (`RpcServerRegisterIf*`) flags, the security
  callback and endpoints. They work at the interface-registration layer; this plugin reads
  the endpoint-registration and named-object creation layers and classifies first-writer
  squattability.
- The MITRE weakness definitions
  [CWE-421](https://cwe.mitre.org/data/definitions/421.html),
  [CWE-283](https://cwe.mitre.org/data/definitions/283.html) and
  [CWE-668](https://cwe.mitre.org/data/definitions/668.html) are the weaknesses this plugin
  operationalizes at the binary layer.

This project is not affiliated with or endorsed by any of these projects or their authors.

## Development

Run the tests the way CI does, under each of Python 3.10 to 3.13:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

The core has line and branch coverage of at least 90 percent (enforced by `fail_under`).

| Variable | Effect |
| --- | --- |
| `BN_INSTALL_DIR` | Points `tests/test_api_conformance.py` at a Binary Ninja installation; the test is skipped when none is found. |
| `ENDPOINT_OBJECT_SQUATTABILITY_PERF` | Enables the opt-in wall-clock checks; they never run in the default suite, where the bounds are asserted functionally. |

## License

The repository bundles two pieces of third-party material, each with its notice:

- `.github/workflows/release.yml` is Vector 35's sample plugin release workflow
  ([Vector35/sample_plugin](https://github.com/Vector35/sample_plugin)), copied unmodified;
  see [`.github/PROVENANCE.md`](.github/PROVENANCE.md).
- `tests/fake_binaryninja/` is a hand-written stand-in for the Binary Ninja Python API
  ([Vector35/binaryninja-api](https://github.com/Vector35/binaryninja-api)), used only by the
  tests; see [`tests/fake_binaryninja/PROVENANCE.md`](tests/fake_binaryninja/PROVENANCE.md).

MIT, see [LICENSE](LICENSE).
