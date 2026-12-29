# Counter-Strike 2 (Source 2) - Particle Feature-Conditional Expression Engine (`particles.dll`)

> **Binary Target**: `particles.dll` (Base Address: `0x180000000`, Subsystem: `CParticleSystemDefinition`)
> **Condition Strings**: `0x1804E2F00`, `0x1804E3028`, `0x180522A3F`, `0x180522A60`, `0x1804F0817`
> **Branch-Name Table**: `engine2.dll` `.data:0x1806B1630` (10 entries)
> **Grammar**: ANTLR3-generated lexer and parser, 53 token types
> **Evaluator**: `ConditionExpression::Compile` `0x18044AD80`, lexer `mTokens` `0x18044C960`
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

Variables whose name starts with `$` are rejected before evaluation: the compiler walks the symbol table and
reports `Disallowed variable name: %s` (`0x18048AF48`). `$` names are reserved for engine-provided variables
and cannot appear in a definition condition, so such a string never gates anything.

## 3. Grammar

Conditional strings are not parsed by hand-written code: `particles.dll` links an ANTLR3-generated
lexer, and the grammar's token table is intact in the image.

| Evidence | Address (build 27459479) |
| :--- | :--- |
| `ConditionLexer::mTokens` (1151 bytes, entered through a vtable) | `0x18044C960` |
| `tokenNames[]`, 53 entries, token types 4..52 | `.data:0x180597F40` |
| ANTLR `NoViableAltException` template `"1:1: Tokens : ( T__40 | ... )"` | `0x1804CC2E0` |
| `"lexer->mTokens(): Error: No lexer rules were added"` | `0x1804CF790` |

`mTokens` classifies one character at a time and returns the lexer alternative number; on input it
cannot match it records error code `3` and position, then returns `-1`. That `-1` is the fail-closed
path described in §5.

The parse entry point names its top-level rule explicitly, which fixes the grammar root:

```asm
lea     r8, aExpr            ; "expr"
mov     r9d, 0A8h            ; rule slot inside the parser object
call    ConditionExpression::Compile
```

| Unit | Address | Role |
| :--- | :--- | :--- |
| `ExpressionCompiler::Compile` | `0x18044AA90` | builds a text `CUtlBuffer` over the source, compiles rule `expr`, then rejects `$` variables |
| `ConditionExpression::Compile` | `0x18044AD80` | input stream, lexer, token stream, parser, rule invocation, error-count check |
| `ConditionLexerNew` | `0x18044FCF0` | allocates the lexer recognizer |
| `ConditionTokenStreamNew` | `0x180455940` | allocates the token stream |
| `ConditionParserNew` | `0x180453220` | allocates the parser recognizer and installs `tokenNames[]` |
| `ConditionParser::expr` | `0x180452D00` | rule at slot `+0xA8`, the grammar root |

### Token inventory

| Type | Token | Type | Token |
| :--- | :--- | :--- | :--- |
| 4 / 5 | `OPEN_PAREN` `CLOSE_PAREN` | 27 | `SCOPE_QUALIFIER` (`::`) |
| 6 | `ID` | 28..30 | `DOUBLE_QUOTE_CHAR` `STRING_CHAR` `SINGLE_QUOTE_CHAR` |
| 7 / 8 | `LITERAL_TRUE` `LITERAL_FALSE` | 31 / 32 | `NEWLINE` `LINE_CONTINUATION` |
| 9 / 10 | `POS_INTLITERAL` `POS_FLOATLITERAL` | 33..35 | `ESCAPE_CHAR` `BACKSLASH_CHAR` `ESCAPE_CODE` |
| 11 / 12 | `DOUBLE_QUOTED_STRING` `SINGLE_QUOTED_STRING` | 36 / 37 | `SINGLE_LINE_COMMENT` `ML_COMMENT` |
| 13 | `NEGATIVE_TOK` (`-`) | 38 / 39 | `WS` `UNRECOGNIZED` |
| 14 / 15 | `DOUBLE_AND` `DOUBLE_OR` | 40..45 | `.` `!` `*` `/` `%` `+` |
| 16..19 | `COMMA` `TOK_COLON` `OPEN_BRACE` `CLOSE_BRACE` | 46..49 | `<` `>` `<=` `>=` |
| 20..22 | `OPEN_BRACKET` `CLOSE_BRACKET` `SEMICOLON` | 50..52 | `==` `!=` `?` |
| 23 / 24..26 | `OP_EQUAL` (`=`) `DIGIT` `ID_CHAR` `EXPONENT` | | |

Identifiers are a single `ID` token covering `A`..`z`, so names are caseless at the lexer level.
`t` and `f` enter the lexer as separate alternatives 23 and 24, which is how `LITERAL_TRUE` and
`LITERAL_FALSE` are recognised.

### Recovered rule ladder

Every parser rule is a thin function: push a FOLLOW set, call exactly one sub-rule, check the error
flag, then either rewind or report. Tracing those calls from the root (`tools/ida/trace_rule_chain.py`)
yields the grammar's precedence ladder, and the FOLLOW set of each sub-rule call names the operator
that binds at that level.

| Depth | Rule slot | Address | FOLLOW of the sub-rule call | Binds |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `expr` `+0xA8` | `0x180452D00` | `<EOR>` | root |
| 2 | `ternary` `+0xF8` | `0x180452E20` | `<EOR>`, `'?'` | `cond ? a : b` |
| 3 | `logical_or` `+0xF0` | `0x180451DB0` | `<EOR>`, `DOUBLE_OR` | `\|\|` |
| 4 | `logical_and` `+0xE8` | `0x180451250` | `<EOR>`, `DOUBLE_AND` | `&&` |
| 5 | `equality` `+0xE0` | `0x1804513F0` | `<EOR>`, `'=='`, `'!='` | `==` `!=` |
| 6 | `relational` `+0xD8` | `0x180452990` | `<EOR>`, `'<'`, `'>'`, `'<='`, `'>='` | `<` `>` `<=` `>=` |
| 7 | `additive` `+0xD0` | `0x180450F30` | `<EOR>`, `NEGATIVE_TOK`, `'+'` | `+` `-` |
| 8 | `multiplicative` `+0xC8` | `0x180451A70` | `<EOR>`, `'*'`, `'/'`, `'%'` | `*` `/` `%` |
| 9 | `unary` `+0xC0` | `0x180453000` | `<EOR>` | prefix `!`, `-` |
| 10 | `postfix` `+0xB8` | `0x180452800` | `<EOR>`, `'.'` | `.member` |
| 11 | `primary` `+0xB0` | `0x180452190` | `<EOR>`, `CLOSE_PAREN` | literals, `(` expr `)`, call args |
| 12 | `arguments` `+0x108` | `0x180451770` | `CLOSE_PAREN`, `COMMA` | comma-separated list |
| 13 | `argument` `+0x100` | `0x1804516E0` | `<EOR>` | one argument expression |

One shared helper (`0x1800D06A0`) is called once per rule: ANTLR3 runtime glue, not grammar.

The rule bodies confirm the ladder independently of the FOLLOW sets: each one tests exactly the
operator bits assigned to it, as `tools/ida/annotate_rule_tokens.py` shows.

| Rule | Operator bits in the body | Meaning |
| :--- | :--- | :--- |
| `ternary` | `0x34`, `0x11` | `'?'`, `TOK_COLON` |
| `logical_or` | `0x0F` | `DOUBLE_OR` |
| `logical_and` | `0x0E` | `DOUBLE_AND` |
| `equality` | `0x32`, `0x33` | `'=='`, `'!='` |
| `relational` | `0x2E`..`0x31` | `'<'`, `'>'`, `'<='`, `'>='` |
| `additive` | `0x2D`, `0x0D` | `'+'`, `NEGATIVE_TOK` |
| `multiplicative` | `0x2A`..`0x2C` | `'*'`, `'/'`, `'%'` |
| `unary` | `0x29`, `0x0D` | `'!'`, `NEGATIVE_TOK` |
| `postfix` | `0x28` | `'.'` |
| `primary` | `0x0A`, `0x0B`, `0x0C`, `0x18` | `POS_FLOATLITERAL`, `DOUBLE_QUOTED_STRING`, `SINGLE_QUOTED_STRING`, `DIGIT` |

Hex constants inside `[...]` are struct displacements (`[rcx+20h]` is not `LINE_CONTINUATION`), so
they must be stripped before reading a body; `annotate_rule_tokens.py` does that.

Seven slots the root never reaches (`+0x18`, `+0x38`, `+0x58`, `+0x78`, `+0x98`, `+0x110`,
`+0x118`) are **not grammar rules**. Their bodies contain neither rule calls nor token comparisons:
`+0x110` is 8 bytes, `+0x118` is 86 bytes of prologue, and the other five are 108..123 byte stubs
sharing one shape (`mov ecx, 10h`, stack setup). Those five also sit at a fixed stride of `0x20`
and are written by `ConditionParserNew` together with a `1` marker, i.e. they belong to a separate
recognizer table. The rule table is therefore exactly the thirteen rules above.

Consequence for the punctuation tokens: `COMMA` (`0x10`) is tested by `arguments` and `TOK_COLON`
(`0x11`) by `ternary`, but `OPEN_BRACE` (18), `CLOSE_BRACE` (19), `OPEN_BRACKET` (20),
`CLOSE_BRACKET` (21) and `SEMICOLON` (22) are tested by no rule at all. The lexer emits them, the
parser never accepts them, so a condition containing `[`, `]`, `{`, `}` or `;` fails to parse and
gates to false.

### Expression tree

The parser does not fold to a boolean while parsing: it builds typed nodes. `primary` calls
`0x180450010`, which is the `CGenericExpr_StringLiteral` factory:

```asm
lea     rcx, ??_7CGenericExpr_StringLiteral@@6B@   ; node vftable
mov     [rbx], rcx
mov     dword ptr [rbx+8], 3                        ; node kind, 3 = string literal
call    CBufferString copy                          ; +0x10: the literal value
mov     [rbx+20h], edi                              ; +0x20: auxiliary field
```

Node layout: `+0x00` vftable, `+0x08` kind, `+0x10` string value, `+0x20` auxiliary. `arguments`
appends argument pointers with `0x1804509C0`, which is the ordinary `CUtlVector` growth
(`m_Size`/`m_Capacity`, `UtlVectorMemory_CalcNewAllocationCount`, `UtlVectorMemory_Alloc`,
`mov [rax+rbp*8], r14`), so an argument list is `CUtlVector<CGenericExpr*>`.

The classes are RTTI-named, and `tools/ida/find_ast_classes.py` recovers the whole family: eleven
node types plus a base. Each rule of the ladder has exactly one node type, which is an independent
confirmation that the ladder is not an artifact of the call graph.

| Rule | Node type | vftable | `??_G` (scalar deleting destructor) |
| :--- | :--- | :--- | :--- |
| `primary` | `CGenericExpr_BoolLiteral` | `0x1804CCA18` | inlined in `primary` |
| `primary` | `CGenericExpr_IntLiteral` | `0x1804CC9D8` | inlined in `primary` |
| `primary` | `CGenericExpr_FloatLiteral` | `0x1804CC998` | inlined in `primary` |
| `primary` | `CGenericExpr_VariableReference` | `0x1804CCA58` | inlined in `primary` |
| `primary` | `CGenericExpr_StringLiteral` | `0x1804CC958` | `0x180450010` |
| `postfix` | `CGenericExpr_Property` | `0x1804CCA98` | `0x180450280` |
| `unary` | `CGenericExpr_Unary` | `0x1804CC800` | `0x1804503C0` |
| all six binary levels | `CGenericExpr_Binary` | `0x1804CC858` | `0x1804500A0` |
| `ternary` | `CGenericExpr_TernaryConditional` | `0x1804CC910` | `0x180450340` |
| `arguments` | `CGenericExpr_FunctionCall` | `0x1804CCAD8` | `0x180450140` |
| base of all | `CGenericExprPart` | `0x1804CC7D0` | `0x180450070` |

Node sizes come from the destructors themselves: each ends in `operator delete(this, size)`
(`sub_1800D06C0`), and `EDX` holds the size.

| Class | `sizeof` | Layout |
| :--- | :--- | :--- |
| `CGenericExprPart` | `0x10` | `+0x00` vftable, `+0x08` node kind |
| `CGenericExpr_Binary` | `0x28` | `+0x10` operator code, `+0x18` left, `+0x20` right |
| `CGenericExpr_TernaryConditional` | `0x28` | `+0x10` condition, `+0x18` then-branch, `+0x20` else-branch |
| `CGenericExpr_Property` | `0x28` | `+0x10` base expression, `+0x18` property name (`CBufferString`) |
| `CGenericExpr_FunctionCall` | `0x40` | `+0x10` function name (`CBufferString`), `+0x20` argument vector |

### Value model

Every binary level has the same shape; `additive` (`0x180450F30`) is the reference. A level routine
allocates a 0x10 `CGenericExprPart`, parks its **operator code** in that temp node's kind slot, then
builds the real 0x28 node with `kind = 1` (`2` for the ternary level) and copies the code into `+0x10`:

```asm
cmp     eax, 1Bh                  ; token id of '?'
jz      short l_ternary
mov     dword ptr [rbx+8], 1      ; kind = 1 (binary level)
jmp     short l_build
l_ternary:
mov     dword ptr [rbx+8], 2      ; kind = 2 (ternary)
l_build:
mov     ecx, 10h                  ; temp: sizeof CGenericExprPart
call    MemAlloc_AllocFunc
mov     dword ptr [rax+8], 4      ; temp.kind := OPERATOR CODE ('+' = 4)
...
mov     ecx, 28h                  ; sizeof CGenericExpr_Binary
call    sub_1800D06A0             ; operator new
mov     [rax], r15                ; vftable = CGenericExpr_Binary
mov     dword ptr [rax+8], 1      ; kind = 1
mov     [rax+10h], edx            ; operator code, copied from the temp node
mov     [rax+18h], left
mov     [rax+20h], right
```

The engine **does** keep its own operator numbering, and the pairing is now proven operator by
operator rather than inferred from rule order. `tools/ida/dump_operator_codes.py` walks the
control-flow graph of each level routine and reports, per block that stores a code, the token loaded
into `edx` on the way into the node constructor (`call qword ptr [rax+20h]`) and the immediate stored
into `[this+8]` right after it, so both halves of the pairing come from the same block:

| code | token | operator | level routine | block |
| :---: | :---: | :--- | :--- | :--- |
| `1` | `0x2A` | `*` | `multiplicative` | `0x180451C3D` |
| `2` | `0x2B` | `/` | `multiplicative` | `0x180451C06` |
| `3` | `0x2C` | `%` | `multiplicative` | `0x180451BCF` |
| `4` | `0x2D` | `+` | `additive` | `0x180451086` |
| `5` | `0x0D` | `-` (`NEGATIVE_TOK`) | `additive` | `0x1804510C1` |
| `6` | `0x2E` | `<` | `relational` | `0x180452BF5` |
| `7` | `0x2F` | `>` | `relational` | `0x180452BBB` |
| `8` | `0x30` | `<=` | `relational` | `0x180452B81` |
| `9` | `0x31` | `>=` | `relational` | `0x180452B44` |
| `10` | `0x32` | `==` | `equality` | `0x1804515D1` |
| `11` | `0x33` | `!=` | `equality` | `0x180451597` |

Every path has the same shape, which is why the pairs are trustworthy:

```asm
lea     r8, off_1805982C8       ; static per-operator descriptor
mov     edx, 2Ah                ; operator token
call    qword ptr [rax+20h]     ; virtual node constructor
mov     rcx, [rax+8]            ; ... node -> part
mov     rax, [rcx+10h]
cmp     byte ptr [rax], 1       ; node kind check
mov     dword ptr [r8+8], 1     ; code 1 for '*'
```

The code follows the token with two offsets, and the seam is where `-` sits: codes `1..4` are tokens
`0x2A`..`0x2D` (code = token − `0x29`), code `5` is `NEGATIVE_TOK` (`0x0D`), and codes `6..11` are
tokens `0x2E`..`0x33` (code = token − `0x28`). The lexer emits `NEGATIVE_TOK` instead of a dash
character, so `-` is the one operator whose code cannot be derived from its source text — it is
inserted between `+` and `<` and shifts everything above it.

The descriptor loaded into `r8` is **not** an operator name: `tools/ida/dump_operator_names.py` shows
eleven static records of `0x18` bytes holding a self pointer, a `1`, a `0` and two per-operator words
(`0x3FD0`/`0x200` for `*`, `+`, `<`, `==`; `0x2000`/`0x2000` for `-`; `2`/`0x1C00` for `%`), with no
string anywhere in the record or behind its pointers. The token is therefore the only witness for an
operator's identity, and the table above is what it says.

`&&` and `||` have no operator code of their own: `logical_and` and `logical_or` write only the node
kind `1` and dispatch through a temporary `CGenericExprPart`, so `12` / `13` do not exist. They are
distinct node kinds, not arithmetic operators.

**Two earlier revisions of this section were wrong and are withdrawn.** The first published the code
table above but with the per-level pairing guessed from rule order; the second retracted the table
entirely, claiming `+0x10` receives a *token category* fetched with `imul eax, eax, 10` and
`[ctx+rdx+30h]`. The scan settles it: the codes `1..11` cannot be token categories (tokens are `0xD`
to `0x34`), they are written as immediates in the level routines, and no `imul` appears in any of the
level routines at all. The `imul` / `[ctx+rdx+30h]` path may exist in another routine, but it is not
what fills the operator field.

Beware when scanning: a value seen at `[this+8]` inside a binary level is an operator code, not a
node kind, and `1` in the same list is the real node's kind, because the level routine writes both.

One `CGenericExpr_Binary` class serves all six binary levels, so the operator is a field, not a type.

### Subset implemented here

The reference implementation follows the whole ladder of §3, one parse function per rule:

```text
expression      := ternary
ternary         := or_expr [ '?' ternary ':' ternary ]
or_expr         := and_expr ( '||' and_expr )*
and_expr        := equality ( '&&' equality )*
equality        := relational ( ('==' | '!=') relational )*
relational      := additive ( ('<' | '>' | '<=' | '>=') additive )*
additive        := multiplicative ( ('+' | '-') multiplicative )*
multiplicative  := unary ( ('*' | '/' | '%') unary )*
unary           := ('!' | '-') unary | primary
primary         := '(' expression ')' | literal | identifier
literal         := 'true' | 'false' | integer | float | '...' | "..."
identifier      := [A-Za-z_][A-Za-z0-9_]* ( '::' [A-Za-z_][A-Za-z0-9_]* )*
integer         := [0-9][A-Za-z0-9_]*                 (decimal or 0x hex)
float           := [0-9]+ '.' [0-9]+ [ ('e'|'E') ['+'|'-'] [0-9]+ ]
```

Precedence, tightest first: `!` `-` (prefix) -> `*` `/` `%` -> `+` `-` -> `<` `>` `<=` `>=` ->
`==` `!=` -> `&&` -> `||` -> `? :`. Single pass, no backtracking; a syntax error invalidates the
condition instead of throwing.

The operator codes of the implementation are the codes of the DLL, declared as
`enum class OperatorCode` in the public header, with `FeatureCondition::OperatorCodeFor()` /
`OperatorName()` so the verification suite asserts the numbering instead of trusting a comment.

Evaluation rules, all fail-closed — nothing here guesses:

| construct | rule |
| :--- | :--- |
| `+` `-` `*` | integer when both operands are integers, float when either is a float |
| `/` | integer division for two integers, float division otherwise; divisor `0` yields `Unknown` |
| `%` | integral only: a float operand or a `0` divisor yields `Unknown` |
| `<` `>` `<=` `>=` | numeric comparison; any non-numeric operand yields `Unknown` |
| arithmetic on non-numbers | `Bool`, `String`, `Enum`, `Unresolved` are not numbers -> `Unknown` |
| `-x` | numeric negation; non-numeric operand -> `Unknown` |
| `c ? a : b` | `c` true -> `a`, false -> `b`; `c` unknown -> the value only if both branches agree, else `Unknown` |

`.member` (postfix, node kind `8`) stays out of scope: its semantics are not recovered, so a condition
containing `.` outside a number literal is rejected (invalid -> gate false) rather than approximated.
The same applies to `[`, `]`, `{`, `}` and `;`, which the lexer emits and no rule consumes.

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
resolve.

Fail-closed goes deeper than the evaluator: parse errors are accumulated, not thrown. `0x18044AA20`
appends `"\n"` and then the message into a `CBufferString` held by the compile context
(`ctx+0x20`, string at `+0x8`) and sets the "had error" byte at `+0x10`; `ConditionExpression::Compile`
returns `false` as soon as `Lexer encountered %d error(s)` or `Parser encountered %d error(s)` counts a
non-zero total, and the empty-string path reports `No input data for '%s'. (Empty buffer.)`. The caller
therefore gets either a valid tree or `false` plus a newline-separated explanation — never a partially
built expression. `&&` and `||` short-circuit, so the right-hand operand is not evaluated once the left-hand side decided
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
| **Test 14** | Lexer token facts | `LITERAL_TRUE` / `LITERAL_FALSE` are literals, not field lookups; `SCOPE_QUALIFIER` (`::`) joins a name; quoted forms agree; `$`-prefixed variables rejected | **PASS** |
| **Test 15** | Out of scope is rejected | `.member`, `[`, `{`, `;` are still rejected and gate to false | **PASS** |
| **Test 16** | Operator codes | the eleven codes `1..11` of §3 with their source text, `None` for unknown text, name round-trip | **PASS** |
| **Test 17** | Arithmetic | `*` `/` `%` bind tighter than `+` `-`; integer vs float division; left associativity; prefix `-`; field arithmetic | **PASS** |
| **Test 18** | Relational | `<` `>` `<=` `>=` on integers, floats and fields; `<=` is not read as `<` plus `=` | **PASS** |
| **Test 19** | Arithmetic fails closed | division and remainder by zero, float remainder, `Bool` and `String` operands, unknown operand, `1 / 0 == 0` stays `Unknown` | **PASS** |
| **Test 20** | Ternary | `? :` selection, ternary inside a comparison, unknown condition with agreeing and disagreeing branches, missing `:` | **PASS** |

### Execution Command

```bat
cd docs\simulators
build_feature_conditional_sim.bat
```

```text
 Checks passed: 119 / 119
 ALL 20 / 20 FEATURE-CONDITIONAL TEST SUITES PASSED SUCCESSFULLY!
```

The suite counter is dynamic: it prints the number of `RunTest*` cases it actually ran, so adding a
case cannot leave a stale total behind.

## 9. Reconstructed Behaviour Not Verified From Bytes

Lexing is verified from bytes (§3): token inventory, caseless `ID`, the `true` / `false` keywords, the
`-1` fail-closed return and the error record. What remains reconstructed is the evaluation layer above
the parser, each item isolated behind the public API:

1. Kleene semantics for undecidable operands, and propagation of `Unknown` through `!`, `&&`, `||`.
2. Short-circuit evaluation of `&&` / `||` (observed through lookup counters, not through bytes).
3. Caseless comparison of identifier spellings and string values at evaluation time.
4. `InheritableBool` ordinals (`UNSET = 0`, `FALSE = 1`, `TRUE = 2`); they only affect `== <number>`
   forms, never name-based comparisons.
5. Parse trees for `<`, `>`, `<=`, `>=`, the arithmetic operators and the ternary `? :` are now built
   and evaluated, but the *value model* behind them is reconstructed, not read from bytes: integer vs
   float promotion, integer division truncation, `%` refusing float operands, division by zero and
   non-numeric operands yielding `Unknown`, and the "both branches must agree" rule for a ternary with
   an undecidable condition. No shipped condition in this build uses these operators, so no shipped
   behaviour contradicts the reconstruction.
6. `.member` (postfix, node kind `8`) semantics: the node class and its kind are recovered, the
   resolution rule is not, so the reference implementation rejects it.
7. One compiled condition per distinct condition string, cached per definition.
