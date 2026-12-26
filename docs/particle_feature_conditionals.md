# Counter-Strike 2 (Source 2) - Particle Feature-Conditional Expression Engine (`particles.dll`)

> **Binary Target**: `particles.dll` (Base Address: `0x180000000`, Subsystem: `CParticleSystemDefinition`)
> **Condition Strings**: `0x1804E2F00`, `0x1804E3028`, `0x180522A3F`, `0x180522A60`, `0x1804F0817`
> **Branch-Name Table**: `engine2.dll` `.data:0x1806B1630` (10 entries)
> **Language**: `!` / `==` / `!=` / `&&` / `||` over definition fields, `mod` and symbolic constants
> **Verification Status**: 13 / 13 Test Suites Verified with MSVC x64 (`/std:c++20 /O2 /EHsc /W4 /WX`) ([`cs2_particle_feature_conditional_sim.cpp`](simulators/cs2_particle_feature_conditional_sim.cpp))

---

## 1. Subsystem Overview

Every authorable field of a `CParticleSystemDefinition` carries a short textual condition that gates the field's
runtime behaviour and its editor tooltip. The conditions are stored next to the field metadata, in the same
`.rdata` blob as the tooltips themselves:

| Address | String |
| :--- | :--- |
| `0x1804E2E38` | `Simulation Options` |
| `0x1804E2E50` … `0x1804E2EE0` | field tooltips (`minimum CPU level`, `time to sleep when not drawn`, …) |
| `0x1804E2F00` | `mod != hlx` |
| `0x1804E2F10` | `simulated on the GPU` (the field this condition gates) |
| `0x1804E3028` | `m_nViewModelEffect == INHERITABLE_BOOL_TRUE` |
| `0x1804E30C8` | `Rendering Options` |
| `0x180522A3F` | `!m_bCastShadows \|\| mod == csgo` |
| `0x180522A60` | `m_bCastShadows \|\| m_nLightType == PARTICLE_LIGHT_TYPE_FX \|\| mod == csgo` |
| `0x1804F0817` | `mod != dota`, `mod == dota`, `mod != dota && mod != hlx` |

The evaluator is therefore a small expression virtual machine: parse once per definition, evaluate against the
definition's current field values and the active branch.

```mermaid
flowchart LR
    VPCF[".vpcf definition\nfield + condition string"] --> Cache["ConditionCache\n(parse once per string)"]
    Cache --> AST["AST\n(Literal / Field / ! / == / && / ||)"]
    Fields["Definition field values\n(bool / int / enum / string)"] --> Eval
    Mod["mod\n(branch name)"] --> Eval
    AST --> Eval["Evaluator\n(Kleene logic)"] --> Gate{"Gate == True ?"}
    Gate -->|yes| Feature["Field behaviour enabled"]
    Gate -->|no / unknown| Off["Field behaviour default"]
```

## 2. Operands

| Operand form | Resolution |
| :--- | :--- |
| `true` / `false` | boolean literal, caseless |
| `mod` | active branch name, a **string** operand |
| definition field (`m_bCastShadows`, `m_nLightType`, `m_nViewModelEffect`) | typed value: `bool`, `int`, `float`, `enum`, `string`; names resolved caselessly like KV3 keys |
| integer literal | decimal or `0x` hex |
| quoted string (`'csgo'`, `"csgo"`) | string literal |
| anything else (`INHERITABLE_BOOL_TRUE`, `PARTICLE_LIGHT_TYPE_FX`, `hlx`, `csgo`) | **unresolved text**, meaningful only inside a comparison — as a symbolic constant when compared against an enum, as a branch name when compared against `mod` |

`mod` is supplied by the engine's branch-name table, `engine2.dll` `.data:0x1806B1630`:

```
left4dead2, cs2, csgo, cstrike, dod, hl1mp, tf, hl2mp, dota, citadel
```

A condition naming a branch that is absent from the table (e.g. `mod != hlx`) is permanently true in a CS2 build:
the path is compiled in and unreachable rather than absent.

## 3. Grammar

```text
expression := or_expr
or_expr    := and_expr ( '||' and_expr )*
and_expr   := equality ( '&&' equality )*
equality   := unary ( ('==' | '!=') unary )*
unary      := '!' unary | primary
primary    := '(' expression ')' | integer | string | identifier
integer    := [0-9][A-Za-z0-9_]*        (decimal or 0x hex)
string     := '...' | "..."             (no escape sequences)
identifier := [A-Za-z_][A-Za-z0-9_]*
```

Precedence, tightest first: `!` -> `==` / `!=` -> `&&` -> `||`. The grammar is recursive descent, single pass,
no backtracking; a syntax error invalidates the condition instead of throwing.

## 4. Comparison Semantics

| Left operand | Right operand | Result |
| :--- | :--- | :--- |
| `string` | `string` | caseless text compare |
| `string` | unresolved text | caseless text compare (`mod == csgo`) |
| `enum` | unresolved text | name compare (`m_nLightType == PARTICLE_LIGHT_TYPE_FX`) |
| `enum` | `enum` | names first, then ordinals |
| `enum` | `int` | ordinal compare |
| `bool` | `bool` | value compare |
| `bool` | `int` / `float` / `enum` | boolean numericised to `0` / `1` |
| `int` / `float` | `int` / `float` | numeric compare |
| unresolved text | number | `Unknown` — a bare name carries no number |
| any | `Invalid` | `Unknown` |

`INHERITABLE_BOOL_*` is a tri-state: `UNSET` is **not** equal to `INHERITABLE_BOOL_TRUE`, which is what makes
`m_nViewModelEffect == INHERITABLE_BOOL_TRUE` usable as a gate.

## 5. Three-Valued Logic and Fail-Closed Gating

Undecidable operands propagate as an explicit third truth value instead of an error:

```
TriNot(Unknown)         = Unknown
TriAnd(False, x)        = False        TriAnd(True, True)   = True     otherwise Unknown
TriOr (True,  x)        = True         TriOr (False, False)= False    otherwise Unknown
Gate()                  = (Evaluate() == True)
```

A condition that cannot be decided **disables** the feature — the engine never enables behaviour it could not
resolve. `&&` and `||` short-circuit, so the right-hand operand is not evaluated once the left-hand side decided
the outcome (verified with lookup counters, not by inspection).

## 6. Worked Evaluation Examples

Definition: `mod = cs2`, `m_bCastShadows = 0`, `m_nLightType = PARTICLE_LIGHT_TYPE_POINT`,
`m_nViewModelEffect = INHERITABLE_BOOL_UNSET`.

| Condition | Result | Cause |
| :--- | :--- | :--- |
| `mod != hlx` | `true` | branch name differs |
| `!m_bCastShadows \|\| mod == csgo` | `true` | shadows are off; negation dominates |
| `m_bCastShadows \|\| m_nLightType == PARTICLE_LIGHT_TYPE_FX \|\| mod == csgo` | `false` | no shadows, point light, branch is not csgo |
| `m_nViewModelEffect == INHERITABLE_BOOL_TRUE` | `false` | `UNSET` is not `TRUE` |
| `m_bNoSuchField` | `false` (Unknown) | undecidable, fails closed |

## 7. Implementation Map

| Unit | Responsibility |
| :--- | :--- |
| [`game/particles/feature_conditional.h`](../game/particles/feature_conditional.h) | `ConditionValue`, `Tri`, `InheritableBool`, `IConditionContext`, `FeatureCondition`, `DefinitionContext`, `ConditionCache` |
| [`game/particles/feature_conditional.cpp`](../game/particles/feature_conditional.cpp) | lexer/parser, `ValueEquals`, Kleene evaluator with short-circuit, condition cache |
| [`docs/simulators/cs2_particle_feature_conditional_sim.cpp`](simulators/cs2_particle_feature_conditional_sim.cpp) | verification suite |

`FeatureCondition` is immutable after `Compile()` and safe to cache per raw condition string; `IConditionContext`
is the single extension point for field storage, keeping the evaluator independent of how a definition is laid out
in memory.

## 8. Verification Suite & Test Results

[`cs2_particle_feature_conditional_sim.cpp`](simulators/cs2_particle_feature_conditional_sim.cpp), executed via
[`build_feature_conditional_sim.bat`](simulators/build_feature_conditional_sim.bat).

| Test Suite | Area Verified | Invariant | Result |
| :--- | :--- | :--- | :--- |
| **Test 1** | Branch operand | `mod != hlx` true on `cs2`, false on `hlx`; caseless spelling | **PASS** |
| **Test 2** | Conjunction precedence | two-branch exclusion (`mod != csgo && mod != hlx`): false for each excluded branch, true for the rest | **PASS** |
| **Test 3** | Shadow default | `!m_bCastShadows \|\| mod == csgo` across the three branch/shadow combinations | **PASS** |
| **Test 4** | Three-term chain | light-type / shadow / branch disjunction, all four operand paths | **PASS** |
| **Test 5** | Inheritable tri-state | `UNSET` and `FALSE` are not `TRUE`; name and ordinal comparison | **PASS** |
| **Test 6** | Short-circuit | `&&` stops at 1 lookup, `||` evaluates both, measured by counters | **PASS** |
| **Test 7** | Fail-closed | four unknown-operand forms never gate to `true` | **PASS** |
| **Test 8** | Symbolic constants | name match, mismatch, `0x` ordinal compare | **PASS** |
| **Test 9** | String literals | single/double quotes, reversed operand order, caseless | **PASS** |
| **Test 10** | Malformed input | 8 broken conditions rejected with an error offset, no crash | **PASS** |
| **Test 11** | Whitespace & nesting | tabs/newlines, deep parentheses, `a \|\| b && c` grouping | **PASS** |
| **Test 12** | Branch table | all 10 entries: `mod != hlx` true everywhere, `mod == csgo` unique | **PASS** |
| **Test 13** | Condition cache | parse once per distinct string, stable identity, cached programs still evaluate | **PASS** |

### Execution Command

```bat
cd docs\simulators
build_feature_conditional_sim.bat
```

```text
 Checks passed: 54 / 54
 ALL 13 / 13 FEATURE-CONDITIONAL TEST SUITES PASSED SUCCESSFULLY!
```

## 9. Reconstructed Behaviour Not Verified From Bytes

The following is reconstructed from the captured condition strings and Source 2 conventions. Each item is isolated
behind the public API so it can be corrected once the evaluator routine itself is disassembled:

1. Operator set and precedence (`!`, `==` / `!=`, `&&`, `||`); no arithmetic, relational or bitwise operators
   appear in any captured condition.
2. Kleene semantics for undecidable operands, and fail-closed gating.
3. Short-circuit evaluation of `&&` / `||`.
4. Caseless identifier and string comparison.
5. `InheritableBool` ordinals (`UNSET = 0`, `FALSE = 1`, `TRUE = 2`); they only affect `== <number>` forms, never
   name-based comparisons.
6. One compiled condition per distinct condition string, cached per definition.
