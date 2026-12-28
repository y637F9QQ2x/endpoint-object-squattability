<!-- Copy of the real-file measurement record kept with the plugin, 2026-12-29. Local paths are shortened. -->

# endpoint-object-squattability - released 1.1.0 on set A

Date: 2026-12-29. Route: B (BN facts from runs/factsA -> plugin facts -> released core). Route A was not run: the plugin has no byte entry point (the core reads facts only, the adapter needs a live BinaryView), and there is no `answers/endpoint-object-squattability/A/` key.

## Released copy and version
- Source: `bn-measure/_released/endpoint-object-squattability` (git archive of tag 1.1.0, already present). Inner `__version__` 1.1.0.
- Orchestrator status with `--plugins-root bn-measure/_released` (`runs/factsA/_tools/orch_status.py`, run with the bn-orchestrator-mcp venv python): row `endpoint-object-squattability` version 1.1.0, location `bn-measure/_released/endpoint-object-squattability`, released_copy true, fallback none, binaryninja not imported. Saved at `runs/setA/endpoint-object-squattability/_orch_status.json`.
- Every run JSON records `plugin_version` 1.1.0, `core_file` = `.../_released/endpoint-object-squattability/endpoint_object_squattability/core/report.py`, and `binaryninja_imported` false.

## Files used (set A)
| file | sha256 (file = facts sha) | facts |
|---|---|---|
| StorSvc.dll 10.0.26100.10248 | 6be92ca57e2fdb7b070a5d64b81a28e014c61d0b97613b51043ab77fb3705f16 | runs/factsA/StorSvc.dll__6be92ca5.json |
| trkwks.dll 10.0.29698.1000 | 0822558b8a449fe60db4fbd706975e9a314464de991118639e72e6687310d15d | runs/factsA/trkwks.dll__0822558b.json |
| embeddedmodesvc.dll 10.0.26100.9818 | f4b8a5dbe2dc04261b085e9d7a7dc8739756cd8ad55c9a778d919384d4063ce7 | runs/factsA/embeddedmodesvc.dll__f4b8a5db.json |
| srvsvc.dll 10.0.26100.10248 | b0a8ea88f1a43a41dfd544c2aeaa5048e0731121f5d8dea119ab89e2a99b2316 | runs/factsA/srvsvc.dll__b0a8ea88.json |
| appinfo.dll 10.0.26100.10248 | 0a2256ce353e737f12fb6fa256dc929e97df011b246429363c7b075f67d958c5 | runs/factsA/appinfo.dll__0a2256ce.json |
| XblGameSave.dll 10.0.26100.8115 | 9d2eacbc8fd2e43fdd2b680804a7aca3da5f22fc98ef9436601d5aa8c159bfd3 | runs/factsA/XblGameSave.dll__9d2eacbc.json |
| localspl.dll 10.0.18362.693 | 7a3fd7887f77030168644a740f9377f00d51e790f4c5536789673653acb1a1b8 | runs/factsA/localspl.dll__7a3fd788.json |

Not run (no facts): kernelbase.dll, LenovoAICCLoader.exe, ClipSp.sys, zabbix_agentd.exe, usoclient.exe (5 of 12).

## Method
- Our converter `runs/setA/endpoint-object-squattability/_tools/route_b.py` (no binaryninja import) rebuilds `bn_adapter.build_facts`: sites = BN code xrefs of each tracked IAT slot, each confirmed as `call [rip+slot]` with capstone; operands = the call expression in BN HLIL text of the containing function (constant only when HLIL prints nullptr, an integer, a string literal or `&data_X`, else non-constant, like `_const_int`); a constant SECURITY_ATTRIBUTES pointer is read with pefile (section writability from the header). `OBJECT_PARAM_LAYOUT` is read from the released `bn_adapter.py` as text (ast), the module is never imported.
- HLIL text lines carry the statement address; for 16 sites it is a few bytes after the call instruction (for example StorSvc CreateEventW call 0x180026824, HLIL line 0x180026830), so the converter takes the first statement at or after the call, within 0x30 bytes, that names the callee.
- Site coverage gap: the factsA pass capped HLIL subjects, so 55 object sites have no HLIL in the facts and were NOT run: localspl 37 (CreateEventW 28, CreateFileMappingW 4, CreateMutexExW 2, CreateSemaphoreExW 2, CreateNamedPipeW 1), StorSvc 10, appinfo 5, srvsvc 3. 4 registration xrefs point at delay-load thunks (`__imp_load_*`) and were dropped. A live-BN supplement (`_tools/supp_hlil.py`) was prepared and the slot taken, but heavy.py refused to start the silent instance (exit 75, 983 MB free) and the slot was released. So localspl's one pipe site and its 37 object sites are not measured.
- Answer key: `oracle.py <pe> <facts> --check` run now on the same facts, written to `answers/endpoint-object-squattability/B/<file>.json`.
- Fidelity spot-check (`_tools/spot.py`, capstone + pefile), 13 sampled sites: every one matches the facts. Examples: embeddedmodesvc 0x1800048e9 `xor ecx,ecx` (SA NULL), `lea rdx,[rsp+0x50]` (stack name); XblGameSave 0x18001059f `xor ecx,ecx`, `mov r9,r8` (name = parameter); appinfo 0x180010977 `xor edx,edx` (SA NULL); srvsvc 0x180013bfc `xor r8d,r8d` (Endpoint NULL); trkwks 0x18000a95c `lea rdx,[rsp+0x30]` (OA on stack). The string `Local\SM0:%lu:%lu:%hs` is present in StorSvc, embeddedmodesvc, srvsvc, appinfo and XblGameSave.

## Before-numbers (runs)
| file | rows | by severity (h/m/l) | by category (EPM/pipe/obj) | counts reg/obj/fixed/dyn | sites not run | core s | convert+core wall s | oracle wall s |
|---|---|---|---|---|---|---|---|---|
| StorSvc.dll | 2 | 0/2/0 | 2/0/0 | 3/12/0/1 | 12 | 0.0002 | 0.46 | 0.37 |
| trkwks.dll | 1 | 0/0/1 | 0/0/1 | 3/5/2/0 | 0 | 0.0005 | 0.33 | 0.43 |
| embeddedmodesvc.dll | 4 | 0/4/0 | 1/0/3 | 2/7/0/1 | 0 | 0.0002 | 0.30 | 0.37 |
| srvsvc.dll | 4 | 0/0/4 | 0/0/4 | 5/20/3/0 | 5 | 0.0003 | 0.39 | 0.59 |
| appinfo.dll | 8 | 0/2/6 | 6/0/2 | 8/6/1/1 | 5 | 0.0003 | 0.34 | 0.30 |
| XblGameSave.dll | 4 | 0/4/0 | 1/0/3 | 2/6/0/1 | 0 | 0.0002 | 0.51 | 0.36 |
| localspl.dll | 0 | 0/0/0 | 0/0/0 | 0/1/0/0 | 37 | 0.0001 | 0.40 | 0.41 |

complete true and truncated [] on all seven. No crash, hang or empty output; counts equal the key's counts on every file.

## Judgement (M5)
- Plugin vs answer key (same facts): 23/23 rows right. By kind/severity: EPM medium 4/4, EPM low 6/6, port/object medium 8/8, port/object low 5/5; no high row (0/0), no pipe row (0/0). Required places (key rows): 23/23. Documented cases: 0/0 (no spec.json, no documented case on set A). Undecided share: 11/23 rows (48%) are low review rows (6 EPM ambiguous, 5 SD unresolved).
- The plugin-vs-oracle agreement is close to automatic: both apply the same documented rules to the same operands. It tests the core's rules, not whether the facts are true.
- Blind judgement from bytes and HLIL (all 23 rows, file order, then address; plugin confidence not used): 21/23 right.
  - WRONG appinfo.dll 0x180010977 CreateFileMappingW, medium "section ... (a name, unknown namespace) is given a NULL security descriptor". HLIL `PWSTR lpName = nullptr` at 0x18001092b, bytes `mov [rsp+0x28], r14`, r14 = 0. The section has no name. The NULL reaches the call through a variable, so the constant-only reader counts it as "a computed name".
  - WRONG srvsvc.dll 0x18001641d NtCreateEvent, low "(a name, unknown namespace) has an unresolved security-descriptor operand". OBJECT_ATTRIBUTES.ObjectName (`[rbp-0x68]`) = rsi = 0 (HLIL `var_1a0_1 = 0`). The event has no name.
  - Right by the stated code facts but misleading: the 4 WIL `ProcessLocalStorageData::Acquire` CreateMutexExW rows (embeddedmodesvc 0x1800048e9, 0x18000c2d9, XblGameSave 0x180007da9, appinfo 0x180010c4e) print "unknown namespace" at medium. The name is formatted from `Local\SM0:%lu:%lu:%hs` (pid-scoped Local\), which the documented rule would rank low if it had resolved the name.
  - EPM medium rows (StorSvc 0x18003e4b2/0x18003e4d7, embeddedmodesvc 0x180009307, XblGameSave 0x180083139): right. ncalrpc is bound with RpcServerUseProtseqW only, no Ep call, then RpcEpRegisterW.
  - appinfo EPM low x6: right. The binary has both RpcServerUseProtseqW(ncalrpc) and RpcServerUseProtseqEpW(ncalrpc, "AppInfoSandboxLaunch").
- By severity (blind): medium 11/12 (91.7%), low 10/11 (90.9%), all 21/23 (91.3%).
- Auditor read of the top 20 (12 medium + the first 8 low): 4 worth following up, the 4 EPM-medium rows (dynamic ncalrpc endpoint registered at the endpoint mapper, the RPC-Racer class). The import table shows the same at once (RpcServerUseProtseqW without any RpcServerUseProtseqEp* plus RpcEpRegisterW). Borderline fifth: srvsvc 0x1800164ff, a named global event `\BaseNamedObjects\Srv-Smb1Started` with a NULL SD in OBJECT_ATTRIBUTES. The row only says "unresolved SD" and does not show the name; a strings view shows it. The other object rows are WIL helper objects, a parameter-named Event wrapper, or the false section row. The plugin shows nothing that imports, strings and xrefs do not show as fast.

## Pass/fail per criterion
| criterion | result |
|---|---|
| >=95% right among highest-severity rows (medium is the highest present) | FAIL 11/12 (91.7%) blind; 12/12 vs key |
| >=85% right among all rows | PASS 21/23 (91.3%) blind; 23/23 vs key |
| >=85% required places found | PASS on the run sites: 23/23 key, 21/21 blind-true. Not measured for the 55 sites without facts (localspl 37) |
| >=80% documented cases found | N/A 0/0 |
| no crash/hang/silent-cut/wrong-count | PASS (complete, no truncation, counts = key) |
| >=5 of top-20 worth following up and shows something plain views do not | FAIL 4/20 (5 at most counting a borderline row); nothing beyond imports and strings |
| README/plugin.json sentences true on real files | FAIL, see below |

Overall: FAIL (highest-severity precision, usefulness, one README sentence).

## README / plugin.json sentences found untrue on set A
- "It lists the registrations and named objects in the binary that a lower-privileged process can pre-create": appinfo 0x180010977 (unnamed section) and srvsvc 0x18001641d (unnamed event) are listed as named objects ("a name").
- "Each tracked site is classified into one of three categories": not true as worded. Sites with NULL names and protseq calls produce no row (documented elsewhere, so this is a wording issue only).
- Not verified (needs live BN): "Each row names the function that contains the site" (the Markdown/site_functions path), the menu command, the settings, and "The report is also written to the log".

## Defects and observations
1. NULL name reaching the call through a variable counts as a name (appinfo 0x180010977 medium, srvsvc 0x18001641d low). Both are false object rows on real files. HLIL keeps the zero in a variable (`lpName = nullptr`, `var_1a0_1 = 0`), so the constant-only reader sees "a computed name".
2. A computed name prints "unknown namespace" at medium even when the format string fixes a `Local\` prefix (WIL `Local\SM0:%lu:%lu:%hs`, 4 rows). This matches the documented rule, so it is not a defect, but it inflates the medium tier.
3. Possible silent miss (not verified): srvsvc calls `RpcServerUseProtseqEpW(L"ncalrpc", 10, NULL, NULL)` at 0x180013bfc and 0x180015624 with a NULL Endpoint (bytes: `xor r8d,r8d`). The plugin counts these as fixed-endpoint calls and so reports nothing for RpcEpRegisterW "XactSrv service" / "IdSegSrv service". Whether rpcrt4 then assigns a dynamic endpoint was not checked.
4. Measurement gaps: 55 object sites lack HLIL in factsA (localspl 37, including its only CreateNamedPipeW, so the pipe category stayed unexercised); 5 set-A files lack facts; high-severity and pipe rows were unreachable. The pipe and high EPM/permissive rows need set B or a live-BN run when memory allows.

Weak point status: not a listed weak point (N/A).

Artifacts: rows `runs/setA/endpoint-object-squattability/<file>.json`; plugin facts and site logs `.../_plugin_facts/`; oracle facts `.../_oracle_facts/`; key `answers/endpoint-object-squattability/B/`; tools `.../_tools/{route_b,compare,spot,supp_hlil}.py`.

## Set B decision

Date: 2026-12-29. Independent deciding judge. Route B only (BN facts from `runs/factsB` -> plugin facts -> core), for the same reason as on set A; the oracle is route B too.

### Versions
- RELEASED: `git archive 1.1.0` extracted to `bn-measure/_decideB/endpoint-object-squattability/released`.
- FIXED: workspace HEAD `ee70df2` at `suite/endpoint-object-squattability` (the fix commit "Document name-resolution and endpoint-posture limits in the README"). `git diff 1.1.0 HEAD` touches core/adapter docstrings and comments only (no logic change), plus README.md and plugin.json. Inner `__version__` is still 1.1.0 in both.
- Both runs: `binaryninja_imported` false; core_file = the respective tree's `core/report.py`.
- Driver: `_decideB/.../tools/route_b.py` (the set-A converter with the plugin-root path changed, nothing else); comparison `tools/cmp.py`; byte spot-check `tools/spot.py` (capstone + pefile). Outputs in `_decideB/endpoint-object-squattability/out/{released,fixed,key}/`.

### Files used (set B; sha256 checked on disk = facts sha256)
| file | sha256 | facts |
|---|---|---|
| appidsvc.dll 10.0.26100.8457 | 0505c43da0a303f6c5a4b0f48727744a7f55d8ab88adf54c7350d6ef75cfe0f6 | runs/factsB/appidsvc.dll__0505c43d.json |
| bthserv.dll 10.0.26100.10068 | fb54b90661225d5c811ac9e600eef066a524bac4a3405e06a9fddd7d01eea52a | runs/factsB/bthserv.dll__fb54b906.json |
| spoolsv.exe 10.0.19041.1052 | 9173a9237b82b7a2bf80d7d70ff65f09a89097cb32f04725b861d8faf6515f9a | runs/factsB/spoolsv.exe__9173a923.json |
| schedsvc.dll 10.0.26100.9974 | 8854c53d903aef6f3ff705156a44bf59dd4c6edc37a553ab0907e5a2033e35a4 | runs/factsB/schedsvc.dll__8854c53d.json |
| sysmain.dll 10.0.26100.10068 | 5315ab473e9669af1bf2b55e8977077dc6a6870842543f82e21cf0cdea312996 | runs/factsB/sysmain.dll__5315ab47.json |
| rpcrt4.dll 10.0.26100.10248 | ef2659839f09392846c24488d498f6cf0da8a34db433f07fc7e374d46f16f538 | runs/factsB/rpcrt4.dll__ef265983.json |
| usosvc.dll 10.0.26100.10068 | 91ef3c2445eb5766751bf39643bdf26f9826acfcb94f7899c8aa983b99e3c26d | runs/factsB/usosvc.dll__91ef3c24.json |
| WinRing0x64.sys (negative) | sha per facts runs/factsB/WinRing0x64.sys__11bd2c9f.json | 0 rows both versions, key 0 rows |

Skipped because runs/factsB holds no facts for them: maintenanceservice.exe 20.0.0.4833, zam64.sys, LineUpdater.exe, wimmount.sys, cmstp.exe (5 of 12 set-B subjects); negatives bcmfn2.sys, RTCore64.sys, maintenanceservice.exe 128.0.0.2246.
Skipped sites (containing function lacks HLIL in factsB): 59 object sites: sysmain 25, spoolsv 16, schedsvc 9, rpcrt4 9. These include rpcrt4's only CreateNamedPipeW and NtCreateNamedPipeFile, so the pipe category is again unexercised.

### Results (released and fixed are identical)
Rows, counts, by_severity, complete (true) and truncated ([]) are equal between RELEASED and FIXED on all 8 files, and equal to the oracle key (rows and counts) on all 8.

| file | rows | h/m/l | EPM/pipe/obj | reg/obj/fixed/dyn |
|---|---|---|---|---|
| appidsvc.dll | 1 | 0/1/0 | 1/0/0 | 2/4/0/1 |
| bthserv.dll | 6 | 0/6/0 | 1/0/5 | 2/25/0/1 |
| spoolsv.exe | 6 | 0/0/6 | 6/0/0 | 6/0/0/0 |
| schedsvc.dll | 3 | 0/3/0 | 3/0/0 | 6/13/0/3 |
| sysmain.dll | 2 | 0/1/1 | 0/0/2 | 2/8/1/0 |
| rpcrt4.dll | 1 | 0/0/1 | 0/0/1 | 0/1/0/0 |
| usosvc.dll | 4 | 0/4/0 | 0/0/4 | 0/4/0/0 |
| WinRing0x64.sys | 0 | 0/0/0 | 0/0/0 | 0/0/0/0 |

Blind judgement from bytes and HLIL (all 23 rows):
- WRONG sysmain.dll 0x1800413a6 CreateFileMappingW, medium, the same section message as appinfo 0x180010977 on set A. HLIL `var_260.q = 0` at 0x18004138f, bytes `mov qword ptr [rsp+0x28], rbx` with rbx = NO_ERROR (0) since 0x180041330 on that path. The file-backed section has no name. Same defect as set A (NULL name through a variable).
- Right: 5 EPM medium (appidsvc 0x18000be93, bthserv 0x18000e621, schedsvc 0x18007c517 / 0x18007feb5 / 0x18007ff1f): the raw import scan shows RpcServerUseProtseqW and no RpcServerUseProtseqEp* in each.
- Right (review rows): 6 spoolsv EPM low (no protseq call in the file at all, so posture unresolved); rpcrt4 0x180091983 NtAlpcCreatePort low (stack OBJECT_ATTRIBUTES); sysmain 0x1800c4bf9 low (`Global\PfIuHistoryStoreSection`, stack SECURITY_ATTRIBUTES).
- Right: bthserv 0x18001b753 CreateEventW medium; name formatted from `Global\BTH_UNINSTALL_DEVICE_%s`, NULL SA. The row says "unknown namespace" but medium is the documented severity for a NULL SD in a non-Local namespace.
- Right by the documented rule but misleading: 8 WIL rows at medium (bthserv 0x18000444d, 0x180004841 mutex, 0x180004c92, 0x180004d18 semaphore; usosvc 0x18000437d, 0x18000b631 mutex, 0x1800047b2, 0x180004838 semaphore). `Local\SM0:%lu:%lu:%hs` and `_p0` are present in both files; resolved, these would be Local (low).

| measure | RELEASED | FIXED |
|---|---|---|
| right among highest-severity rows (medium; no high row) | 14/15 (93.3%) blind; 15/15 vs key | same |
| right among all rows | 22/23 (95.7%) blind; 23/23 vs key | same |
| required places found | 23/23 key rows; 22/22 blind-true rows (59 sites and 5 files not measured) | same |
| documented cases found | 0/0 (N/A) | same |
| crash/hang/silent-cut/wrong-count | none; counts = key on 8/8 | same |
| top 20 worth following up | 6/20 (5 EPM medium + bthserv Global event); all 6 also visible from imports/strings | same |

Top 20 = 15 medium + first 5 low (spoolsv EPM). The 5 EPM rows follow from the import table alone (RpcServerUseProtseqW without Ep* plus RpcEpRegisterW). The bthserv event's Global name is in the strings view and the row does not print it.

### README / plugin.json on set B
- RELEASED: the two set-A sentences fail here as well. The named-objects sentence is false on sysmain 0x1800413a6 (unnamed section listed as named); the three-categories sentence is false as worded because unnamed and protseq sites give no row.
- FIXED: the new Limitations sentences are true on the run files: a NULL name through a variable is listed as "a name" (sysmain 0x1800413a6); the WIL `Local\SM0` mutex is "unknown namespace" at medium (bthserv x2, usosvc x2); every RpcServerUseProtseqEp call counts as fixed (sysmain: fixed_endpoints 1, no EPM row); the "same leads are visible in imports and strings" sentence holds. plugin.json longdescription sentences checked hold. One sentence is still untrue as worded: "a tracked site that matches none of them, such as an unnamed object ..., produces no row" (sysmain 0x1800413a6 is an unnamed object that produced a row; the opening paragraph and Limitations admit this, so it is an internal contradiction). Not documented: the WIL semaphore rows (SemaphoreValue) have the same Local\ inflation as the mutex.
- The live-BN items left open on set A stay open on set B, and the caps behavior also needs live BN.

### Pass line, FIXED on set B
| criterion | result |
|---|---|
| >=95% highest-severity rows right | FAIL 14/15 (93.3%) |
| >=85% all rows right | PASS 22/23 (95.7%) |
| >=85% required places | PASS 22/22 on run sites (not measured: 59 sites, 5 files) |
| >=80% documented cases | N/A 0/0 |
| no crash/hang/silent-cut/wrong-count | PASS |
| >=5 of top 20 worth following and beyond plain views | FAIL 6/20 worth following, none beyond imports/strings |
| every README/plugin.json sentence true | FAIL (one parenthetical contradicted by sysmain 0x1800413a6); otherwise true |

Weak point confirmed on set B: yes, the NULL-name-through-variable false row (sysmain 0x1800413a6, medium) in both versions; the fix documents it but does not change behavior. The WIL Local\ inflation is 8 of 15 medium rows.

Decision: reduced. The fix changed only documentation; behavior is identical to 1.1.0. The claims are now mostly true, but the plugin still misses the highest-severity precision bar and the usefulness bar on set B (as on set A). Pipe category and 59 object sites remain unmeasured.

## Final record summary (2026-12-29)

This summary was assembled from the run, fix and decide outputs on disk; it adds no new measurement.

- Set A was measured on the released version only. Numbers for the fixed version on set A are not measured.
- Set B was measured on both versions, with identical results (see "Set B decision").
- Each set used 7 files with distinct sha256 values, listed in its "Files used" table.
- The fix measured as FIXED was the local commit ee70df2 "Document name-resolution and endpoint-posture limits in the README" (README.md and plugin.json, 27 insertions, 4 deletions). It was unpushed at measurement time and was later folded into the commit that adds this record.
